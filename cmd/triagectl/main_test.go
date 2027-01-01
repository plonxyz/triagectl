package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"github.com/plonxyz/triagectl/internal/collectors"
	"github.com/plonxyz/triagectl/internal/models"
)

type fake struct {
	id string
	f  func(ctx context.Context) ([]models.Artifact, error)
}

func (f fake) ID() string          { return f.id }
func (f fake) Name() string        { return f.id }
func (f fake) Description() string { return f.id }
func (f fake) RequiresRoot() bool  { return false }
func (f fake) Collect(ctx context.Context) ([]models.Artifact, error) {
	return f.f(ctx)
}

func one(id string) []models.Artifact {
	return []models.Artifact{{Timestamp: time.Now(), CollectorID: id, ArtifactType: id, Hostname: "h", Data: map[string]interface{}{"k": id}}}
}

func good(id string) fake {
	return fake{id, func(context.Context) ([]models.Artifact, error) { return one(id), nil }}
}

func setup(t *testing.T, cols ...collectors.Collector) *options {
	t.Helper()
	old, oldGrace := collectors.Registry, grace
	collectors.Registry, grace = cols, 200*time.Millisecond
	t.Cleanup(func() { collectors.Registry, grace = old, oldGrace })
	opt, err := parseArgs([]string{"--output", t.TempDir(), "--html", "--csv", "--timeline"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	return opt
}

func dbPath(t *testing.T, opt *options) string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(opt.output, "*", "artifacts.db"))
	if len(m) != 1 {
		return ""
	}
	return m[0]
}

func query(t *testing.T, path, q string) string {
	t.Helper()
	db, err := sql.Open("sqlite3", "file:"+path+"?mode=ro")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var s sql.NullString
	db.QueryRow(q).Scan(&s)
	return s.String
}

func TestArgumentsThatCannotBeMeant(t *testing.T) {
	for _, args := range [][]string{
		{"--collectors", "ssh_confg"},
		{"--collectors", "ssh_config,nope"},
		{"--collectors", " , "},
		{"--concurrency", "0"},
		{"--timeout", "0"},
		{"--collector-timeout", "-1"},
		{"--html", "ssh_config"},
		{"-html", "--", "x"},
	} {
		if _, err := parseArgs(args, io.Discard); err == nil {
			t.Errorf("%q was accepted", args)
		}
	}
	opt, err := parseArgs([]string{"--collectors", "ssh_config, firewall"}, io.Discard)
	if err != nil || len(opt.active) != 2 {
		t.Errorf("valid IDs: %v, %v", opt, err)
	}
}

func TestCompleteRun(t *testing.T) {
	opt := setup(t, good("a"), good("b"))
	var out, errOut bytes.Buffer
	if code := run(context.Background(), opt, &out, &errOut); code != 0 || errOut.Len() > 0 {
		t.Fatalf("exit code %d, stderr %q", code, errOut.String())
	}
	dir := filepath.Dir(dbPath(t, opt))
	for _, name := range []string{"artifacts.db", "artifacts.csv", "timeline.csv", "report.html"} {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || info.Size() == 0 || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: %v, %v", name, info, err)
		}
	}
}

func TestPartialResultsAreKept(t *testing.T) {
	opt := setup(t, good("a"), fake{"p", func(context.Context) ([]models.Artifact, error) {
		return one("p"), errors.New("half of it is missing")
	}})
	var errOut bytes.Buffer
	if code := run(context.Background(), opt, io.Discard, &errOut); code != exitIncomplete {
		t.Errorf("exit code %d, want %d", code, exitIncomplete)
	}
	db := dbPath(t, opt)
	if n := query(t, db, "SELECT count(*) FROM artifacts WHERE collector_id='p'"); n != "1" {
		t.Errorf("%s artifacts of the collector with an error, want 1", n)
	}
	if s := query(t, db, "SELECT status||': '||message FROM collector_runs WHERE collector_id='p'"); s != "incomplete: half of it is missing" {
		t.Errorf("recorded as %q", s)
	}
	if !strings.Contains(errOut.String(), "half of it is missing") {
		t.Errorf("stderr: %q", errOut.String())
	}
}

func TestNoticeIsNoFailure(t *testing.T) {
	opt := setup(t, fake{"n", func(context.Context) ([]models.Artifact, error) { return nil, models.Notice("needs root") }})
	var out bytes.Buffer
	if code := run(context.Background(), opt, &out, io.Discard); code != 0 {
		t.Errorf("exit code %d", code)
	}
	if !strings.Contains(out.String(), "needs root") {
		t.Error("the notice is not shown")
	}
}

func TestStuckAndPanickingCollectors(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	opt := setup(t, good("a"),
		fake{"stuck", func(context.Context) ([]models.Artifact, error) { <-block; return nil, nil }},
		fake{"panic", func(context.Context) ([]models.Artifact, error) { panic("boom") }})
	opt.collectorTimeout, opt.concurrency = 300*time.Millisecond, 1
	start := time.Now()
	if code := run(context.Background(), opt, io.Discard, io.Discard); code != exitIncomplete {
		t.Errorf("exit code %d", code)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
	db := dbPath(t, opt)
	if n := query(t, db, "SELECT count(*) FROM artifacts"); n != "1" {
		t.Errorf("%s artifacts, want the one of the good collector", n)
	}
	if n := query(t, db, "SELECT count(*) FROM collector_runs WHERE status='failed'"); n != "2" {
		t.Errorf("%s failed collectors recorded, want 2", n)
	}
}

func TestInterruptKeepsWhatIsThere(t *testing.T) {
	opt := setup(t, good("a"), fake{"slow", func(ctx context.Context) ([]models.Artifact, error) {
		<-ctx.Done()
		return one("slow"), ctx.Err()
	}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	code := make(chan int, 1)
	go func() { code <- run(ctx, opt, io.Discard, io.Discard) }()

	// The first result must be on disk while the other one still runs.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if db := dbPath(t, opt); db != "" && query(t, db, "SELECT count(*) FROM artifacts") == "1" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("nothing is written before the last collector ends")
		}
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	if c := <-code; c != exitInterrupted {
		t.Errorf("exit code %d, want %d", c, exitInterrupted)
	}
	db := dbPath(t, opt)
	if n := query(t, db, "SELECT count(*) FROM artifacts"); n != "2" {
		t.Errorf("%s artifacts, want 2", n)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(db), "report.html")); err != nil {
		t.Error("no report after an interrupt")
	}
}

func TestOutputThatCannotBeWritten(t *testing.T) {
	opt := setup(t, good("a"))
	opt.output = filepath.Join(opt.output, "file")
	os.WriteFile(opt.output, nil, 0o600)
	if code := run(context.Background(), opt, io.Discard, io.Discard); code != exitError {
		t.Errorf("exit code %d", code)
	}
}
