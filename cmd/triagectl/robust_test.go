package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/plonxyz/triagectl/internal/collectors"
	"github.com/plonxyz/triagectl/internal/models"
)

// TestMain can also play triagectl itself, so that signals can be sent
// to a real process.
func TestMain(m *testing.M) {
	if dir := os.Getenv("TRIAGECTL_TEST_MAIN"); dir != "" {
		collectors.Registry = []collectors.Collector{good("a"), fake{"slow", func(ctx context.Context) ([]models.Artifact, error) {
			select {
			case <-ctx.Done():
				return one("slow"), ctx.Err()
			case <-time.After(3 * time.Second):
				return one("slow"), nil
			}
		}}}
		os.Args = []string{"triagectl", "--output", dir, "--html", "--csv"}
		main()
	}
	os.Exit(m.Run())
}

// start runs triagectl as a process and waits for the first result.
func start(t *testing.T, wrap ...string) (*exec.Cmd, *options) {
	t.Helper()
	opt := &options{output: t.TempDir()}
	args := append(wrap, os.Args[0])
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = append(os.Environ(), "TRIAGECTL_TEST_MAIN="+opt.output)
	cmd.Dir = opt.output
	return cmd, opt
}

func waitForResult(t *testing.T, opt *options) {
	t.Helper()
	for end := time.Now().Add(8 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if db := dbPath(t, opt); db != "" && query(t, db, "SELECT count(*) FROM artifacts") == "1" {
			return
		}
	}
	t.Fatal("no first result")
}

func checkFiles(t *testing.T, opt *options, artifacts string) {
	t.Helper()
	db := dbPath(t, opt)
	if n := query(t, db, "SELECT count(*) FROM artifacts"); n != artifacts {
		t.Errorf("%s artifacts, want %s", n, artifacts)
	}
	for _, name := range []string{"report.html", "artifacts.csv"} {
		if info, err := os.Stat(filepath.Join(filepath.Dir(db), name)); err != nil || info.Size() == 0 {
			t.Errorf("%s is missing: %v", name, err)
		}
	}
}

func TestSignalsSaveWhatIsThere(t *testing.T) {
	for name, signals := range map[string][]syscall.Signal{
		"Ctrl-C": {syscall.SIGINT},
		// A shell that ends can send it more than once.
		"lost connection": {syscall.SIGHUP, syscall.SIGHUP},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cmd, opt := start(t)
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			waitForResult(t, opt)
			for _, s := range signals {
				cmd.Process.Signal(s)
				time.Sleep(2 * time.Millisecond)
			}
			cmd.Wait()
			if c := cmd.ProcessState.ExitCode(); c != exitInterrupted {
				t.Errorf("exit code %d, want %d", c, exitInterrupted)
			}
			checkFiles(t, opt, "2")
		})
	}
}

func TestNohupIsRespected(t *testing.T) {
	t.Parallel()
	cmd, opt := start(t, "/usr/bin/nohup")
	cmd.Stdout = io.Discard
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waitForResult(t, opt)
	cmd.Process.Signal(syscall.SIGHUP)
	cmd.Wait()
	if c := cmd.ProcessState.ExitCode(); c != 0 {
		t.Errorf("exit code %d, want 0", c)
	}
	checkFiles(t, opt, "2")
}

// "| head" or a Ctrl-C that also ends tee must not end the collection.
func TestClosedStdoutDoesNotStopTheCollection(t *testing.T) {
	t.Parallel()
	cmd, opt := start(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stdout = w
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	w.Close()
	waitForResult(t, opt)
	r.Close()
	cmd.Wait()
	if c := cmd.ProcessState.ExitCode(); c != 0 {
		t.Errorf("exit code %d, want 0", c)
	}
	checkFiles(t, opt, "2")
}

func TestRiskScoresReachTheDatabase(t *testing.T) {
	opt := setup(t, fake{"running_processes", func(context.Context) ([]models.Artifact, error) {
		return []models.Artifact{{Timestamp: time.Now(), CollectorID: "running_processes", ArtifactType: "running_process", Hostname: "h",
			Data: map[string]interface{}{"name": "nc", "exe": "/tmp/nc", "pid": int32(7)}}}, nil
	}})
	if code := run(context.Background(), opt, io.Discard, io.Discard); code != 0 {
		t.Errorf("exit code %d", code)
	}
	db := dbPath(t, opt)
	if s := query(t, db, "SELECT risk_score||tags FROM artifacts"); !strings.HasPrefix(s, "50") || !strings.Contains(s, "exe_in_tmp") {
		t.Errorf("stored as %q", s)
	}
	html, _ := os.ReadFile(filepath.Join(filepath.Dir(db), "report.html"))
	if !bytes.Contains(html, []byte("exe_in_tmp")) {
		t.Error("the finding is not in the report")
	}
}

// What could not be written must not be counted as collected, and its
// risk scores must not land on other artifacts.
func TestFailedWriteIsNotRecordedAsComplete(t *testing.T) {
	// No file may grow beyond 400 KB, as on a full disk.
	var old unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_FSIZE, &old); err != nil {
		t.Fatal(err)
	}
	unix.Setrlimit(unix.RLIMIT_FSIZE, &unix.Rlimit{Cur: 400 << 10, Max: old.Max})
	defer unix.Setrlimit(unix.RLIMIT_FSIZE, &old)
	opt := setup(t,
		fake{"big", func(context.Context) ([]models.Artifact, error) {
			var arts []models.Artifact
			for i := 0; i < 3000; i++ {
				arts = append(arts, models.Artifact{Timestamp: time.Now(), CollectorID: "big", ArtifactType: "running_process", Hostname: "h",
					Data: map[string]interface{}{"name": "nc", "exe": "/tmp/nc", "pad": strings.Repeat("x", 500)}})
			}
			return arts, nil
		}}, good("late"))
	opt.concurrency = 1
	opt.active = opt.active[:1]
	late := good("late")
	opt.active = append(opt.active, fake{"late", func(ctx context.Context) ([]models.Artifact, error) {
		time.Sleep(300 * time.Millisecond)
		return late.f(ctx)
	}})
	var errOut bytes.Buffer
	if code := run(context.Background(), opt, io.Discard, &errOut); code != exitError {
		t.Errorf("exit code %d, want %d", code, exitError)
	}
	if !strings.Contains(errOut.String(), "writing big") {
		t.Errorf("stderr does not name the lost artifacts: %q", errOut.String())
	}
	db := dbPath(t, opt)
	stored := query(t, db, "SELECT count(*) FROM artifacts WHERE collector_id='big'")
	if s := query(t, db, "SELECT status||artifact_count FROM collector_runs WHERE collector_id='big'"); s != "incomplete"+stored && s != "failed"+stored {
		t.Errorf("recorded as %q, but %s artifacts are there", s, stored)
	}
	if s := query(t, db, "SELECT risk_score FROM artifacts WHERE collector_id='late'"); s != "0" {
		t.Errorf("a harmless artifact has the risk score %q", s)
	}
}

func TestGlobalTimeoutIsRecorded(t *testing.T) {
	opt := setup(t, fake{"slow", func(ctx context.Context) ([]models.Artifact, error) { <-ctx.Done(); return one("slow"), ctx.Err() }},
		fake{"never", func(ctx context.Context) ([]models.Artifact, error) { <-ctx.Done(); return one("never"), ctx.Err() }})
	opt.timeout, opt.concurrency = 300*time.Millisecond, 1
	if code := run(context.Background(), opt, io.Discard, io.Discard); code != exitIncomplete {
		t.Errorf("exit code %d", code)
	}
	if n := query(t, dbPath(t, opt), "SELECT count(*) FROM collector_runs WHERE message LIKE 'not started%'"); n != "1" {
		t.Errorf("%s collectors recorded as not started, want 1", n)
	}
}

func TestHugeTimeoutIsRefused(t *testing.T) {
	for _, flag := range []string{"--timeout", "--collector-timeout"} {
		if _, err := parseArgs([]string{flag, "9999999999"}, io.Discard); err == nil {
			t.Errorf("%s 9999999999 was accepted and would end at once", flag)
		}
	}
}

// Error messages hold names that the person under investigation chose.
func TestNamesCannotControlTheTerminal(t *testing.T) {
	const evil = "Profile \x1b[2K\x1b[1A\x07\r\u009b1m\u202egnp.exe/History: denied"
	opt := setup(t, fake{"x", func(context.Context) ([]models.Artifact, error) { return nil, fmt.Errorf("%s\nsecond line", evil) }})
	var errOut bytes.Buffer
	run(context.Background(), opt, io.Discard, &errOut)
	if s := errOut.String(); strings.ContainsAny(s, "\x1b\x07\r\u009b\u202e") || !strings.Contains(s, "History: denied") || !strings.Contains(s, "x: second line") {
		t.Errorf("printed: %q", s)
	}
	if s := query(t, dbPath(t, opt), "SELECT message FROM collector_runs"); !strings.Contains(s, evil) {
		t.Errorf("the database does not hold the original: %q", s)
	}
}

func TestTwoRunsInTheSameSecond(t *testing.T) {
	opt := setup(t, good("a"))
	for i := 0; i < 3; i++ {
		if code := run(context.Background(), opt, io.Discard, io.Discard); code != 0 {
			t.Errorf("run %d: exit code %d", i, code)
		}
	}
	if m, _ := filepath.Glob(filepath.Join(opt.output, "*", "artifacts.db")); len(m) != 3 {
		t.Errorf("%d databases, want 3", len(m))
	}
}

// An agent that does not read the output must still be able to stop
// triagectl.
func TestFullPipeDoesNotBlockSignals(t *testing.T) {
	t.Parallel()
	cmd, opt := start(t)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	fd := int(w.Fd()) // each call of Fd makes the pipe blocking again
	unix.SetNonblock(fd, true)
	for _, size := range []int{1024, 1} {
		for err = nil; err == nil; {
			_, err = unix.Write(fd, make([]byte, size))
		}
	}
	unix.SetNonblock(fd, false)
	cmd.Stderr = w
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	w.Close()
	waitForResult(t, opt)
	cmd.Process.Signal(syscall.SIGTERM)
	ended := make(chan struct{})
	go func() { cmd.Wait(); close(ended) }()
	select {
	case <-ended:
	case <-time.After(1500 * time.Millisecond):
		cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-ended:
		case <-time.After(2 * time.Second):
			cmd.Process.Kill()
			t.Fatal("still running after two signals")
		}
	}
}

func TestChownWithoutSudoIsNamed(t *testing.T) {
	opt := setup(t, good("a"))
	opt.chown = true
	t.Setenv("SUDO_UID", "")
	var out bytes.Buffer
	run(context.Background(), opt, &out, io.Discard)
	if !strings.Contains(out.String(), "--chown has no effect") {
		t.Errorf("printed: %s", out.String())
	}
}
