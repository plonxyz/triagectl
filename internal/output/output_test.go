package output

import (
	"bytes"
	"database/sql"
	"encoding/csv"
	"errors"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

var zone = time.FixedZone("TEST", -6*3600)

func sample(event bool) models.Artifact {
	a := models.Artifact{
		Timestamp: time.Date(2026, 1, 2, 3, 4, 5, 678e6, zone), CollectorID: "c", ArtifactType: "zsh_history",
		Hostname: "h", Data: map[string]interface{}{"command": "ls"},
	}
	if event {
		t := time.Date(2026, 1, 1, 0, 0, 0, 123456000, zone)
		a.EventTime = &t
	}
	return a
}

func newDB(t *testing.T) (*SQLiteWriter, *Dir) {
	t.Helper()
	dir, err := CreateDir(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	w, err := NewSQLiteWriter(dir, "artifacts.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	return w, dir
}

func TestSQLiteTimesAreUTC(t *testing.T) {
	w, _ := newDB(t)
	if err := w.WriteMany([]models.Artifact{sample(true), sample(false)}); err != nil {
		t.Fatal(err)
	}
	var ts string
	var et sql.NullString
	w.db.QueryRow("SELECT timestamp, event_time FROM artifacts WHERE id=1").Scan(&ts, &et)
	if ts != "2026-01-02T09:04:05.678Z" || et.String != "2026-01-01T06:00:00.123Z" {
		t.Errorf("timestamp %s, event_time %s", ts, et.String)
	}
	w.db.QueryRow("SELECT event_time FROM artifacts WHERE id=2").Scan(&et)
	if et.Valid {
		t.Errorf("unknown event time is stored as %q, want NULL", et.String)
	}
}

func TestOneBadArtifactDoesNotDropTheOthers(t *testing.T) {
	w, _ := newDB(t)
	bad := sample(false)
	bad.Data = map[string]interface{}{"cpu": math.NaN(), "name": "evil"}
	if err := w.WriteMany([]models.Artifact{sample(false), bad, sample(false)}); err != nil {
		t.Fatal(err)
	}
	var n int
	var data string
	w.db.QueryRow("SELECT count(*) FROM artifacts").Scan(&n)
	w.db.QueryRow("SELECT data FROM artifacts WHERE id=2").Scan(&data)
	if n != 3 || !strings.Contains(data, "evil") {
		t.Errorf("%d rows, second: %s", n, data)
	}
}

func TestScoresAreAddedLater(t *testing.T) {
	w, _ := newDB(t)
	arts := []models.Artifact{sample(false), sample(false)}
	if err := w.WriteMany(arts); err != nil {
		t.Fatal(err)
	}
	arts[1].RiskScore, arts[1].Tags = 90, []string{"x"}
	if err := w.UpdateScores(arts); err != nil {
		t.Fatal(err)
	}
	var id, score int
	var tags string
	w.db.QueryRow("SELECT id, risk_score, tags FROM artifacts WHERE risk_score > 0").Scan(&id, &score, &tags)
	if id != 2 || score != 90 || tags != `["x"]` {
		t.Errorf("id %d score %d tags %s", id, score, tags)
	}
}

func TestCollectorRunsAreRecorded(t *testing.T) {
	w, _ := newDB(t)
	err := w.WriteRun(models.CollectionResult{CollectorID: "tcc", Error: os.ErrPermission, StartedAt: time.Now()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	var status, msg string
	w.db.QueryRow("SELECT status, message FROM collector_runs WHERE collector_id='tcc'").Scan(&status, &msg)
	if status != "failed" || !strings.Contains(msg, "permission") {
		t.Errorf("status %q, message %q", status, msg)
	}
}

func TestOutputIsPrivateAndNotOverwritten(t *testing.T) {
	parent := t.TempDir()
	dir, err := CreateDir(parent, "out")
	if err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(dir.Path); info.Mode().Perm() != 0o700 {
		t.Errorf("directory mode %v", info.Mode())
	}
	f, err := dir.Create("a.csv")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if info, _ := os.Stat(filepath.Join(dir.Path, "a.csv")); info.Mode().Perm() != 0o600 {
		t.Errorf("file mode %v", info.Mode())
	}
	victim := filepath.Join(parent, "victim")
	os.WriteFile(victim, []byte("original"), 0o600)
	os.Symlink(victim, filepath.Join(dir.Path, "b.csv"))
	if f, err := dir.Create("b.csv"); err == nil {
		f.Close()
		t.Error("an existing link was accepted")
	}
	if again, err := CreateDir(parent, "out"); err != nil || again.Path != dir.Path+"-2" {
		t.Errorf("an existing directory was used again: %v, %v", again, err)
	}
	os.Symlink(parent, filepath.Join(parent, "link"))
	if linked, err := CreateDir(parent, "link"); err != nil || linked.Path != filepath.Join(parent, "link-2") {
		t.Errorf("a link in place of the directory was used: %v, %v", linked, err)
	}
}

func TestDatabaseIsPrivate(t *testing.T) {
	_, dir := newDB(t)
	if info, _ := os.Stat(filepath.Join(dir.Path, "artifacts.db")); info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
}

func TestCSVTimesAreUTC(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteCSV(&buf, []models.Artifact{sample(true)}); err != nil {
		t.Fatal(err)
	}
	rows, _ := csv.NewReader(&buf).ReadAll()
	if rows[1][0] != "2026-01-02T09:04:05.678Z" || rows[1][5] != "2026-01-01T06:00:00.123Z" {
		t.Errorf("got %v", rows[1])
	}
}

type fullDisk struct{}

func (fullDisk) Write(p []byte) (int, error) { return 0, errors.New("no space left on device") }

func TestWriteErrorsAreReported(t *testing.T) {
	arts := []models.Artifact{sample(true)}
	if WriteCSV(fullDisk{}, arts) == nil {
		t.Error("CSV: a full disk goes unnoticed")
	}
	if WriteTimeline(fullDisk{}, arts, nil) == nil {
		t.Error("timeline: a full disk goes unnoticed")
	}
}

func TestTimelineNamesTheMeaningOfTheTime(t *testing.T) {
	app := sample(true)
	app.ArtifactType = "recent_file"
	log := sample(true)
	log.ArtifactType = "install_log"
	proc := sample(true)
	proc.ArtifactType = "running_process"
	var buf bytes.Buffer
	if err := WriteTimeline(&buf, []models.Artifact{sample(false), sample(true), app, log, proc}, nil); err != nil {
		t.Fatal(err)
	}
	rows, _ := csv.NewReader(&buf).ReadAll()
	desc := map[string]string{}
	for _, r := range rows[1:] {
		desc[r[5]+r[1]] = r[3]
	}
	const at = "2026-01-01T06:00:00.123456+00:00"
	for key, want := range map[string]string{
		"zsh_history" + at: "Command Executed",
		// The shell did not store a time. The command did not run at
		// the moment of the collection.
		"zsh_history2026-01-02T09:04:05.678000+00:00": "Collection Time",

		"recent_file" + at:     "File Modified",
		"install_log" + at:     "File Modified",
		"running_process" + at: "Process Started",
	} {
		if desc[key] != want {
			t.Errorf("%s: got %q, want %q (all: %v)", key, desc[key], want, desc)
		}
	}
}

func TestRolledBackArtifactsKeepNoID(t *testing.T) {
	w, _ := newDB(t)
	w.db.Exec("PRAGMA max_page_count = 30")
	big := make([]models.Artifact, 500)
	for i := range big {
		big[i] = sample(false)
		big[i].Data = map[string]interface{}{"x": strings.Repeat("x", 1000)}
	}
	if err := w.WriteMany(big); err == nil {
		t.Fatal("want an error")
	}
	for i, a := range big {
		if a.ID != 0 {
			t.Fatalf("artifact %d has the ID %d, but it is not in the database", i, a.ID)
		}
	}
}

// As root, the parent of the output directory can belong to the person
// under investigation. SQLite opens files by path, so a swapped
// directory would send the evidence somewhere else.
func TestSwappedDirectoryGetsNoEvidence(t *testing.T) {
	parent := t.TempDir()
	dir, err := CreateDir(parent, "out")
	if err != nil {
		t.Fatal(err)
	}
	trap := filepath.Join(parent, "trap")
	os.Mkdir(trap, 0o700)
	db, _ := sql.Open("sqlite3", filepath.Join(trap, "artifacts.db"))
	db.Exec("CREATE TABLE x (y)")
	db.Close()
	before, _ := os.ReadFile(filepath.Join(trap, "artifacts.db"))

	// The attacker swaps both directories.
	os.Rename(dir.Path, filepath.Join(parent, "moved"))
	os.Rename(trap, dir.Path)
	w, err := NewSQLiteWriter(dir, "artifacts.db")
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteMany([]models.Artifact{sample(false)}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(filepath.Join(dir.Path, "artifacts.db")); !bytes.Equal(before, after) {
		t.Error("evidence was written into the directory of the attacker")
	}
	stored, err := sql.Open("sqlite3", filepath.Join(parent, "moved", "artifacts.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer stored.Close()
	var n int
	if stored.QueryRow("SELECT count(*) FROM artifacts").Scan(&n); n != 1 {
		t.Errorf("%d artifacts in the real directory, want 1", n)
	}
}

func TestHandOverOnlyTouchesOwnFiles(t *testing.T) {
	dir, err := CreateDir(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	f, err := dir.Create("a.csv")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	other := filepath.Join(t.TempDir(), "other")
	os.WriteFile(other, nil, 0o600)
	os.Link(other, filepath.Join(dir.Path, "planted"))
	var got []string
	err = dir.handOver(func(f *os.File) error { got = append(got, filepath.Base(filepath.Clean(f.Name()))); return nil })
	if err != nil || strings.Join(got, ",") != "a.csv,out" {
		t.Errorf("handed over %q, %v; want a.csv and the directory", got, err)
	}
	// Somebody replaces a file by a link to a foreign one.
	os.Remove(filepath.Join(dir.Path, "a.csv"))
	os.Link(other, filepath.Join(dir.Path, "a.csv"))
	got = nil
	if err := dir.handOver(func(f *os.File) error { got = append(got, f.Name()); return nil }); err == nil {
		t.Errorf("a replaced file was handed over: %q", got)
	}
}

// The user must be able to reach the files afterwards.
func TestHandOverIncludesNewParents(t *testing.T) {
	top := t.TempDir()
	dir, err := CreateDir(filepath.Join(top, "a", "b"), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	var got []string
	if err := dir.handOver(func(f *os.File) error { got = append(got, filepath.Base(filepath.Clean(f.Name()))); return nil }); err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != "out,b,a" {
		t.Errorf("handed over %q, want out, b and a", got)
	}
}

// A folder of the person under investigation can pass rights on to
// everything that is created in it, whatever its mode is.
func TestInheritedRightsAreRemoved(t *testing.T) {
	parent := t.TempDir()
	const all = "everyone allow list,search,add_file,delete_child,read,write,delete,file_inherit,directory_inherit"
	if out, err := exec.Command("/bin/chmod", "+a", all, parent).CombinedOutput(); err != nil {
		t.Skipf("no access lists here: %s", out)
	}
	dir, err := CreateDir(filepath.Join(parent, "new"), "out")
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	w, err := NewSQLiteWriter(dir, "artifacts.db")
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	out, _ := exec.Command("/bin/ls", "-leRa", dir.Path).CombinedOutput()
	if strings.Contains(string(out), "allow") || !strings.Contains(string(out), "artifacts.db") {
		t.Errorf("others have access:\n%s", out)
	}
}

func TestDirectoryThatWasSwappedIsRefused(t *testing.T) {
	top := t.TempDir()
	os.Mkdir(filepath.Join(top, "open"), 0o755)
	os.Chmod(filepath.Join(top, "open"), 0o755)
	os.Mkdir(filepath.Join(top, "full"), 0o700)
	os.WriteFile(filepath.Join(top, "full", "artifacts.db-journal"), nil, 0o600)
	for _, name := range []string{"open", "full"} {
		root, err := os.OpenRoot(filepath.Join(top, name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := secure(root, true); err == nil {
			t.Errorf("%s: accepted as a new private directory", name)
		}
		root.Close()
	}
}
