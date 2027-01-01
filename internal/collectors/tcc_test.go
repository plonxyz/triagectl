package collectors

import (
	"context"
	"errors"
	"io/fs"
	"os/user"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/plonxyz/triagectl/internal/models"
	"github.com/plonxyz/triagectl/internal/syscmd"
)

const accessSchema = `CREATE TABLE access (service TEXT, client TEXT, client_type INTEGER, auth_value INTEGER,
	auth_reason INTEGER, indirect_object_identifier TEXT, last_modified INTEGER);`

type answer struct {
	out, stderr string
	code        int
}

// fakeTCC sets the version of macOS, replaces tccutil, and keeps the
// databases of this Mac out of the test. A question without an answer
// ends like tccutil without an entry: with 1 and without text. The
// answer to "session" tells that nobody is logged in at the screen.
func fakeTCC(t *testing.T, major int, answers map[string]answer) (home string, asked *[]string) {
	t.Helper()
	home, asked = fakeHome(t), new([]string)
	oldMajor, oldTool, oldDB := macOSMajor, tccTool, systemTCC
	t.Cleanup(func() { macOSMajor, tccTool, systemTCC = oldMajor, oldTool, oldDB })
	macOSMajor = func() int { return major }
	systemTCC = filepath.Join(t.TempDir(), "TCC.db")
	tccTool = func(string) (tccutil, error) {
		_, loggedOut := answers["session"]
		return tccutil{func(context.Context) bool { return !loggedOut }, func(ctx context.Context, args ...string) (syscmd.Result, error) {
			q := strings.Join(args, " ")
			*asked = append(*asked, q)
			if ctx.Err() != nil {
				return syscmd.Result{Code: -1}, ctx.Err()
			}
			a, ok := answers[q]
			if !ok {
				a.code = 1
			}
			var err error
			if a.code != 0 {
				err = errors.New("exit status: " + a.stderr)
			}
			return syscmd.Result{Stdout: []byte(a.out), Stderr: a.stderr, Code: a.code}, err
		}}, nil
	}
	return home, asked
}

func permissions(arts []models.Artifact) []string {
	var out []string
	for _, a := range arts {
		out = append(out, strings.Join([]string{a.Data["database_type"].(string), a.Data["service"].(string),
			a.Data["client"].(string), a.Data["decision"].(string)}, " "))
	}
	return out
}

func TestPermissionsOfTheUserComeFromTCCUtil(t *testing.T) {
	_, asked := fakeTCC(t, 27, map[string]answer{
		"list":                      {out: "Camera\nAppleEvents\nkTCCServicePhotos\nMicrophone\nScreenCapture\n"},
		"list -s Camera":            {out: "app.yes\napp.no\n/tmp/gone\n"},
		"list -s AppleEvents":       {out: "app.yes\napp.yes\n"}, // once per target
		"list -s kTCCServicePhotos": {out: "app.no\n"},
		"list -s ScreenCapture":     {out: "app.sys\napp.both\n/gone/too\n"},
		"list -b app.yes":           {out: "granted:\nCamera\nAppleEvents\n\ndenied:\nAppleEvents\ncom.other.thing\n"},
		"list -b app.no":            {out: "limited:\nPhotos\n\ndenied:\nCamera\n"},
		"list -b app.sys":           {out: "granted:\nScreenCapture\n"},
		"list -b app.both":          {out: "denied:\nScreenCapture\n"},
	})
	ins := "INSERT INTO access VALUES ('kTCCServiceScreenCapture',?,0,2,4,'UNUSED',1700000000)"
	makeDB(t, systemTCC, accessSchema, []any{ins, "app.sys"}, []any{ins, "app.both"}, []any{ins, "/gone/too"})

	r := collect(t, &TCCCollector{})
	if r.err != nil {
		t.Error(r.err)
	}
	got := permissions(r.arts)
	slices.Sort(got)
	want := []string{
		"system kTCCServiceScreenCapture /gone/too allowed", // tccutil has nothing to add
		"system kTCCServiceScreenCapture app.both allowed",
		"system kTCCServiceScreenCapture app.sys allowed",
		"tccutil com.other.thing app.yes denied",
		"tccutil kTCCServiceAppleEvents app.yes allowed", // for one target
		"tccutil kTCCServiceAppleEvents app.yes denied",  // for another one
		"tccutil kTCCServiceCamera /tmp/gone unknown",    // the program was deleted
		"tccutil kTCCServiceCamera app.no denied",
		"tccutil kTCCServiceCamera app.yes allowed",
		"tccutil kTCCServicePhotos app.no limited",
		"tccutil kTCCServiceScreenCapture app.both denied", // not what the system database says
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if n := len(*asked); n != 12 { // the services, 5 of them, 6 programs
		t.Errorf("%d questions: %q", n, *asked)
	}
	for _, q := range *asked {
		if strings.Contains(q, "-s") && strings.Contains(q, "-b") {
			t.Errorf("%q answers \"denied\" if it does not know", q)
		}
	}
}

// The help of tccutil could change, and its answers as well.
func TestUnknownAnswersOfTCCUtilAreNamed(t *testing.T) {
	fakeTCC(t, 27, map[string]answer{
		"list": {out: "Camera\nPhotos\n"}, "list -s Camera": {out: "a\n"}, "list -s Photos": {out: "a\n"},
		"list -b a": {out: "something new\nperhaps:\nCamera\ngranted:\nPhotos\n"},
	})
	r := collect(t, &TCCCollector{})
	got := permissions(r.arts)
	slices.Sort(got)
	if want := []string{"tccutil kTCCServiceCamera a unknown", "tccutil kTCCServicePhotos a allowed"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q", got)
	}
	if r.err == nil || !strings.Contains(r.err.Error(), "tccutil: 3 lines") {
		t.Error(r.err)
	}
}

func TestUnmanagedMacIsNamed(t *testing.T) {
	_, asked := fakeTCC(t, 27, map[string]answer{"list": {stderr: "tccutil: Usage: tccutil reset SERVICE [BUNDLE_ID]\n", code: 64}})
	r := collect(t, &TCCCollector{})
	if !models.IsNotice(r.err) || len(r.arts) != 0 || len(*asked) != 1 {
		t.Fatalf("%v, %v, %q", r.arts, r.err, *asked)
	}
	for _, want := range []string{"camera", "Full Disk Access", "managed", "System Settings"} {
		if !strings.Contains(r.err.Error(), want) {
			t.Errorf("%q does not name %q", r.err, want)
		}
	}
}

// On macOS 27.0, tccutil cannot list the services, even if the Mac is
// managed. The help of a managed Mac names both commands.
func TestTCCUtilWithoutListOfServicesIsAProblem(t *testing.T) {
	for _, usage := range []string{
		"tccutil: Usage: tccutil list (-s SERVICE | -b BUNDLE_ID | -s SERVICE -b BUNDLE_ID)\n",
		"tccutil: Usage:\ntccutil reset SERVICE [BUNDLE_ID]\ntccutil list [-s SERVICE | -b BUNDLE_ID | -s SERVICE -b BUNDLE_ID]\n",
	} {
		fakeTCC(t, 27, map[string]answer{"list": {stderr: usage, code: 64}})
		if r := collect(t, &TCCCollector{}); r.err == nil || models.IsNotice(r.err) || !strings.Contains(r.err.Error(), "are missing") {
			t.Error(r.err)
		}
	}
}

// Outside the session of the user, tccutil still answers for the system
// and for MDM profiles. That must not look like everything.
func TestMissingSessionIsNamed(t *testing.T) {
	answers := map[string]answer{"list": {out: "Accessibility\nCamera\n"}, "list -s Accessibility": {out: "mdm.app\n"}, "list -b mdm.app": {out: "granted:\nAccessibility\n"}}
	fakeTCC(t, 27, answers)
	if r := collect(t, &TCCCollector{}); r.err != nil || len(r.arts) != 1 {
		t.Errorf("logged in: %v, %v", r.arts, r.err)
	}
	answers["session"] = answer{}
	fakeTCC(t, 27, answers)
	r := collect(t, &TCCCollector{})
	if r.err == nil || models.IsNotice(r.err) || !strings.Contains(r.err.Error(), "logged in at the screen") || len(r.arts) != 1 {
		t.Errorf("logged out: %v, %v", r.arts, r.err)
	}
}

func TestUserWithoutPermissionsIsNamed(t *testing.T) {
	fakeTCC(t, 27, map[string]answer{"list": {out: "Camera\nMicrophone\n"}})
	if r := collect(t, &TCCCollector{}); !models.IsNotice(r.err) || !strings.Contains(r.err.Error(), "no permission") {
		t.Error(r.err)
	}
}

func TestFailedQuestionsAreCounted(t *testing.T) {
	fakeTCC(t, 27, map[string]answer{
		"list":               {out: "Camera\nMicrophone\nPhotos\n"},
		"list -s Camera":     {stderr: "first failure", code: 1},
		"list -s Microphone": {stderr: "second failure", code: 70},
		"list -s Photos":     {out: "a\n"},
		"list -b a":          {stderr: "third failure", code: 1},
	})
	r := collect(t, &TCCCollector{})
	if got := permissions(r.arts); !reflect.DeepEqual(got, []string{"tccutil kTCCServicePhotos a unknown"}) {
		t.Errorf("got %q", got)
	}
	if r.err == nil || !strings.Contains(r.err.Error(), "3 questions") || !strings.Contains(r.err.Error(), "first failure") ||
		strings.Contains(r.err.Error(), "second failure") {
		t.Error(r.err)
	}
}

func TestTCCUtilStopsWhenTheTimeIsUp(t *testing.T) {
	for _, c := range []struct {
		before int // the time is up before this question is answered
		want   []string
	}{
		{2, nil},
		{3, nil}, // no answer, which is not the answer "unknown"
		{4, []string{"tccutil kTCCServiceCamera a allowed"}},
	} {
		_, asked := fakeTCC(t, 27, map[string]answer{
			"list": {out: "Camera\n"}, "list -s Camera": {out: "a\nb\nc\n"}, "list -b a": {out: "granted:\nCamera\n"},
		})
		ctx, cancel := context.WithCancel(t.Context())
		tool, _ := tccTool("")
		tccTool = func(string) (tccutil, error) {
			return tccutil{tool.session, func(ctx context.Context, args ...string) (syscmd.Result, error) {
				if len(*asked) == c.before-1 {
					cancel()
				}
				return tool.ask(ctx, args...)
			}}, nil
		}
		arts, err := (&TCCCollector{}).Collect(ctx)
		if got := permissions(arts); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%d: got %q", c.before, got)
		}
		if !errors.Is(err, context.Canceled) || len(*asked) != c.before {
			t.Errorf("%d: %v, asked %q", c.before, err, *asked)
		}
	}
}

func TestOlderMacOSIsNotAsked(t *testing.T) {
	_, asked := fakeTCC(t, 26, nil)
	r := collect(t, &TCCCollector{})
	if !models.IsNotice(r.err) || strings.Contains(r.err.Error(), "27") || len(*asked) != 0 {
		t.Errorf("%v, asked %q", r.err, *asked)
	}
}

func TestOldDatabaseOnNewMacOSIsMarked(t *testing.T) {
	home, asked := fakeTCC(t, 27, map[string]answer{
		"list": {out: "Camera\n"}, "list -s Camera": {out: "a\n"}, "list -b a": {out: "granted:\nCamera\n"},
	})
	makeDB(t, filepath.Join(home, "Library/Application Support/com.apple.TCC/TCC.db"), accessSchema,
		[]any{"INSERT INTO access VALUES ('kTCCServiceCamera','a',0,2,2,'UNUSED',1700000000)"})
	r := collect(t, &TCCCollector{})
	want := []string{"user (before macOS 27) kTCCServiceCamera a allowed", "tccutil kTCCServiceCamera a allowed"}
	if got := permissions(r.arts); r.err != nil || len(*asked) != 3 || !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, %v, asked %q", got, r.err, *asked)
	}
}

// tccutil answers only in the session of the user.
func TestTCCUtilRunsAsTheUser(t *testing.T) {
	if got := tccutilCommand(501, 501, "list"); !reflect.DeepEqual(got, []string{"/usr/bin/tccutil", "list"}) {
		t.Errorf("own account: %q", got)
	}
	want := strings.Fields("/bin/launchctl asuser 501 /usr/bin/sudo -n -u #501 -- /usr/bin/tccutil list -s Camera")
	if got := tccutilCommand(0, 501, "list", "-s", "Camera"); !reflect.DeepEqual(got, want) {
		t.Errorf("root: %q", got)
	}
}

// HOME can point to a copy or an image. The answers of this Mac would
// then be entered under the wrong person.
func TestTCCUtilIsOnlyAskedForARealHome(t *testing.T) {
	if _, err := realTCCTool(t.TempDir()); !models.IsNotice(err) || !strings.Contains(err.Error(), "macOS 27 or later") {
		t.Errorf("foreign home: %v", err)
	}
	if _, err := realTCCTool("/does/not/exist"); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("missing home: %v", err) // such an error would be dropped
	}
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	if tool, err := realTCCTool(u.HomeDir); err != nil || tool.ask == nil {
		t.Errorf("own home: %v", err)
	}
}

const managedSchema = `CREATE TABLE managed_overrides (service TEXT, client TEXT, client_type INTEGER, auth_value INTEGER,
	auth_reason INTEGER, indirect_object_identifier TEXT, last_modified INTEGER, admin_auth_value INTEGER);`

func TestManagedPermissionsAreRead(t *testing.T) {
	p := filepath.Join(fakeHome(t), "TCC.db")
	makeDB(t, p, accessSchema+managedSchema,
		[]any{"INSERT INTO access VALUES ('kTCCServiceCamera','a',0,2,2,'UNUSED',1700000000)"},
		[]any{"INSERT INTO managed_overrides VALUES ('kTCCServiceAccessibility','m',0,1,6,'UNUSED',1700000001,2)"})
	arts, err := (&TCCCollector{}).collectTCCDatabase(t.Context(), p, "system")
	want := []string{"system (managed) kTCCServiceAccessibility m unknown", "system kTCCServiceCamera a allowed"}
	if got := permissions(arts); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, %v", got, err)
	}
	if d := arts[0].Data; d["admin_decision"] != "allowed" || d["admin_auth_value"] != int64(2) || arts[0].EventTime == nil {
		t.Errorf("managed entry: %v", d)
	}
	if _, ok := arts[1].Data["admin_auth_value"]; ok {
		t.Errorf("ordinary entry: %v", arts[1].Data)
	}
}

// Only the system database has this table. In the database of a user,
// it can only be a view with SQL of that user.
func TestManagedTableOfAUserIsIgnored(t *testing.T) {
	p := filepath.Join(fakeHome(t), "TCC.db")
	makeDB(t, p, accessSchema+`CREATE VIEW managed_overrides AS SELECT *, 2 AS admin_auth_value FROM access;`,
		[]any{"INSERT INTO access VALUES ('kTCCServiceCamera','a',0,2,2,'UNUSED',1700000000)"})
	arts, err := (&TCCCollector{}).collectTCCDatabase(t.Context(), p, "user")
	if got := permissions(arts); err != nil || !reflect.DeepEqual(got, []string{"user kTCCServiceCamera a allowed"}) {
		t.Errorf("got %q, %v", got, err)
	}
}
