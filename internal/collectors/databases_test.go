package collectors

import (
	"database/sql"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const quarantineSchema = `CREATE TABLE LSQuarantineEvent (
	LSQuarantineEventIdentifier TEXT, LSQuarantineTimeStamp REAL,
	LSQuarantineAgentName TEXT, LSQuarantineAgentBundleIdentifier TEXT,
	LSQuarantineDataURLString TEXT, LSQuarantineOriginURLString TEXT)`

const quarantineFile = "Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2"

func TestQuarantineKeepsRowsWithMissingColumns(t *testing.T) {
	home := fakeHome(t)
	ins := "INSERT INTO LSQuarantineEvent VALUES (?,?,?,?,?,?)"
	makeDB(t, filepath.Join(home, quarantineFile), quarantineSchema,
		[]any{ins, "A", 800000000.5, "Safari", "com.apple.Safari", "https://x.example/a.dmg", "https://x.example/"},
		[]any{ins, "B", 800000001.0, "Chrome", nil, "https://evil.example/b.dmg", nil},
		[]any{ins, "C", 800000002.0, nil, nil, nil, nil})

	r := collect(t, &QuarantineEventsCollector{})
	if r.err != nil {
		t.Fatal(r.err)
	}
	if got := values(r.arts, "quarantine_event", "event_id"); len(got) != 3 {
		t.Fatalf("got events %v, want all three", got)
	}
	want := time.Unix(macEpochUnix+800000000, 5e8).UTC()
	for _, a := range r.arts {
		if a.Data["event_id"] == "A" && (a.EventTime == nil || !a.EventTime.Equal(want)) {
			t.Errorf("event time = %v, want %v", a.EventTime, want)
		}
	}
}

const safariSchema = `
	CREATE TABLE history_items (id INTEGER PRIMARY KEY, url TEXT, visit_count INTEGER);
	CREATE TABLE history_visits (id INTEGER PRIMARY KEY, history_item INTEGER, visit_time REAL, title TEXT);`

func TestSafariVisitWithoutTitleIsKept(t *testing.T) {
	home := fakeHome(t)
	makeDB(t, filepath.Join(home, "Library/Safari/History.db"), safariSchema,
		[]any{"INSERT INTO history_items VALUES (1,'https://no-title.example/',1)"},
		[]any{"INSERT INTO history_visits VALUES (1,1,800000000,NULL)"})

	r := collect(t, &BrowserHistoryCollector{})
	if got := values(r.arts, "safari_history", "url"); !contains(got, "https://no-title.example/") {
		t.Fatalf("visit without a title was lost, got %v", got)
	}
}

// The newest rows of a database in WAL mode are in the -wal file until
// the next checkpoint. They are the ones an investigator needs most.
func TestSafariReadsTheWriteAheadLog(t *testing.T) {
	home := fakeHome(t)
	src := filepath.Join(t.TempDir(), "live.db")
	db, err := sql.Open("sqlite3", src+"?_journal_mode=WAL")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		safariSchema, "PRAGMA wal_checkpoint(TRUNCATE)", "PRAGMA wal_autocheckpoint=0",
		"INSERT INTO history_items VALUES (1,'https://newest.example/',1)",
		"INSERT INTO history_visits VALUES (1,1,800000000,'t')",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	dst := filepath.Join(home, "Library/Safari/History.db")
	os.MkdirAll(filepath.Dir(dst), 0o700)
	for _, ext := range []string{"", "-wal"} {
		in, err := os.Open(src + ext)
		if err != nil {
			t.Fatal(err)
		}
		out, _ := os.Create(dst + ext)
		io.Copy(out, in)
		in.Close()
		out.Close()
	}

	r := collect(t, &BrowserHistoryCollector{})
	if got := values(r.arts, "safari_history", "url"); !contains(got, "https://newest.example/") {
		t.Fatalf("rows that are only in the -wal file are missing, got %v", got)
	}
}

func TestBrowserTimesAreUTC(t *testing.T) {
	home := fakeHome(t)
	when := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	makeDB(t, filepath.Join(home, "Library/Safari/History.db"), safariSchema,
		[]any{"INSERT INTO history_items VALUES (1,'https://s.example/',1)"},
		[]any{"INSERT INTO history_visits VALUES (1,1,?,'t')", float64(when.Unix() - macEpochUnix)})
	makeDB(t, filepath.Join(home, "Library/Application Support/Google/Chrome/Default/History"),
		"CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER)",
		[]any{"INSERT INTO urls VALUES (1,'https://c.example/','t',1,?)", (when.Unix() + 11644473600) * 1e6})

	r := collect(t, &BrowserHistoryCollector{})
	if len(r.arts) != 2 {
		t.Fatalf("got %d visits, want 2", len(r.arts))
	}
	for _, a := range r.arts {
		if a.EventTime == nil || !a.EventTime.Equal(when) {
			t.Errorf("%s: event time = %v, want %v", a.ArtifactType, a.EventTime, when)
		}
		for _, k := range []string{"visit_time", "last_visit_time"} {
			if s, ok := a.Data[k].(string); ok && !strings.HasPrefix(s, "2026-05-06T07:08:09") {
				t.Errorf("%s: %s = %q is not in UTC", a.ArtifactType, k, s)
			}
		}
	}
}

func TestKnowledgeCEventTimeIsTheStartOfUse(t *testing.T) {
	home := fakeHome(t)
	makeDB(t, filepath.Join(home, "Library/Application Support/Knowledge/knowledgeC.db"),
		"CREATE TABLE ZOBJECT (ZVALUESTRING TEXT, ZSTARTDATE TIMESTAMP, ZENDDATE TIMESTAMP, ZSTREAMNAME TEXT)",
		[]any{"INSERT INTO ZOBJECT VALUES ('com.example.app', 800000000, 800000060, '/app/usage')"})

	r := collect(t, &KnowledgeCCollector{})
	if len(r.arts) != 1 {
		t.Fatalf("got %d rows, want 1", len(r.arts))
	}
	want := time.Unix(macEpochUnix+800000000, 0)
	if et := r.arts[0].EventTime; et == nil || !et.Equal(want) {
		t.Errorf("event time = %v, want %v", et, want.UTC())
	}
}

// A view with the expected name would run SQL chosen by the owner of
// the file inside this process, as root under sudo.
func TestViewInsteadOfTableIsRefused(t *testing.T) {
	home := fakeHome(t)
	makeDB(t, filepath.Join(home, quarantineFile), `CREATE VIEW LSQuarantineEvent AS SELECT
		'sql ran' AS LSQuarantineEventIdentifier, 1.0 AS LSQuarantineTimeStamp,
		'' AS LSQuarantineAgentName, '' AS LSQuarantineAgentBundleIdentifier,
		'' AS LSQuarantineDataURLString, '' AS LSQuarantineOriginURLString`)

	r := collect(t, &QuarantineEventsCollector{})
	if contains(values(r.arts, "quarantine_event", "event_id"), "sql ran") {
		t.Error("the SQL of the view was executed")
	}
	if r.err == nil {
		t.Error("a database with a view in place of the table must be reported")
	}
}

func TestGeneratedColumnIsRefused(t *testing.T) {
	home := fakeHome(t)
	makeDB(t, filepath.Join(home, quarantineFile), `CREATE TABLE LSQuarantineEvent (
		LSQuarantineEventIdentifier TEXT AS ('sql ran'), LSQuarantineTimeStamp REAL,
		LSQuarantineAgentName TEXT, LSQuarantineAgentBundleIdentifier TEXT,
		LSQuarantineDataURLString TEXT, LSQuarantineOriginURLString TEXT)`,
		[]any{"INSERT INTO LSQuarantineEvent (LSQuarantineTimeStamp, LSQuarantineAgentName, LSQuarantineAgentBundleIdentifier, LSQuarantineDataURLString, LSQuarantineOriginURLString) VALUES (1,'','','','')"})

	r := collect(t, &QuarantineEventsCollector{})
	if contains(values(r.arts, "quarantine_event", "event_id"), "sql ran") || r.err == nil {
		t.Errorf("generated column accepted: %d rows, err %v", len(r.arts), r.err)
	}
}

func TestUnreadableDatabaseIsAnError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read everything")
	}
	home := fakeHome(t)
	for _, c := range []struct {
		col  Collector
		path string
	}{
		{&QuarantineEventsCollector{}, quarantineFile},
		{&BrowserHistoryCollector{}, "Library/Safari/History.db"},
		{&KnowledgeCCollector{}, "Library/Application Support/Knowledge/knowledgeC.db"},
	} {
		p := filepath.Join(home, c.path)
		write(t, p, "x")
		os.Chmod(p, 0)
		if r := collect(t, c.col); r.err == nil {
			t.Errorf("%s: no access looks like an empty result", c.col.ID())
		}
	}
}

func TestPlantedTempFileIsNotOverwritten(t *testing.T) {
	home := fakeHome(t)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	victim := filepath.Join(t.TempDir(), "victim")
	write(t, victim, "original")
	if err := os.Symlink(victim, filepath.Join(tmp, "quarantine_copy.db")); err != nil {
		t.Fatal(err)
	}
	makeDB(t, filepath.Join(home, quarantineFile), quarantineSchema)
	collect(t, &QuarantineEventsCollector{})
	if b, _ := os.ReadFile(victim); string(b) != "original" {
		t.Fatal("a symlink in the temp directory was followed and its target overwritten")
	}
}
