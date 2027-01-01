package syscmd

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPATHIsIgnored(t *testing.T) {
	dir := t.TempDir()
	mark := filepath.Join(dir, "ran")
	os.WriteFile(filepath.Join(dir, "sw_vers"), []byte("#!/bin/sh\ntouch "+mark+"\n"), 0o755)
	t.Setenv("PATH", dir)
	r, err := Run(context.Background(), "sw_vers", "-productVersion")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(mark); err == nil {
		t.Fatal("a program from PATH was started")
	}
	if len(r.Stdout) == 0 {
		t.Error("no output")
	}
}

func TestUnknownProgramIsAnError(t *testing.T) {
	if _, err := Run(context.Background(), "no-such-tool"); err == nil {
		t.Error("want an error")
	}
}

func TestEnvironmentIsClean(t *testing.T) {
	t.Setenv("DYLD_LIBRARY_PATH", "/tmp/x")
	t.Setenv("MY_TOKEN", "secret")
	r, err := Run(context.Background(), "env")
	if err != nil {
		t.Fatal(err)
	}
	if s := string(r.Stdout); strings.Contains(s, "MY_TOKEN") || strings.Contains(s, "DYLD_") {
		t.Errorf("environment passed on: %s", s)
	}
}

func TestExitCodeAndOutputAreBothReturned(t *testing.T) {
	r, err := Run(context.Background(), "sh", "-c", "echo out; echo err >&2; exit 3")
	if err == nil || r.Code != 3 || string(r.Stdout) != "out\n" || !strings.Contains(err.Error(), "err") {
		t.Errorf("r=%+v err=%v", r, err)
	}
}

func TestContextEndsTheProgram(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Run(ctx, "sleep", "20")
	if err == nil || time.Since(start) > 5*time.Second {
		t.Errorf("err=%v after %v", err, time.Since(start))
	}
}

func TestInputAndUTC(t *testing.T) {
	r, err := RunInput(context.Background(), []byte("hello"), "sh", "-c", "cat; date +%Z")
	if err != nil || string(r.Stdout) != "helloUTC\n" {
		t.Errorf("got %q, %v", r.Stdout, err)
	}
}

// The caller ignores "does not exist" for evidence. A missing tool must
// not look like that.
func TestMissingToolIsNotMissingEvidence(t *testing.T) {
	if _, err := Run(context.Background(), "/usr/libexec/no-such-tool"); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("err = %v", err)
	}
}

func TestLeftoverChildDoesNotHoldUpTheTimeout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	start := time.Now()
	Run(ctx, "sh", "-c", "sleep 8 & sleep 8")
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %v", d)
	}
}

// tccutil takes a program name for a path if a file of that name is in
// the working directory, and launchctl and sudo pass the directory on.
func TestProgramsDoNotStartInAFolderOfTheUser(t *testing.T) {
	t.Chdir(t.TempDir())
	if r, err := Run(t.Context(), "/bin/pwd", "-P"); err != nil || strings.TrimSpace(string(r.Stdout)) != "/" {
		t.Errorf("%q, %v", r.Stdout, err)
	}
}
