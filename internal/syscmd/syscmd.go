// Package syscmd starts programs of macOS. It never looks them up in
// PATH: triagectl often runs as root on a Mac that may be compromised,
// and directories such as /opt/homebrew/bin belong to an ordinary user.
package syscmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// SystemPath lists the directories that only macOS itself can change.
const SystemPath = "/usr/bin:/bin:/usr/sbin:/sbin"

const maxOutput = 256 << 20

// Result is what a program left behind.
type Result struct {
	Stdout []byte
	Stderr string // the first 4 KB
	Code   int
}

// Command prepares a program from SystemPath (or an absolute path) with
// a clean environment. Times are printed in UTC and in English, names
// in UTF-8.
func Command(ctx context.Context, name string, args ...string) (*exec.Cmd, error) {
	path := name
	if !filepath.IsAbs(name) {
		path = ""
		for _, dir := range filepath.SplitList(SystemPath) {
			if info, err := os.Stat(filepath.Join(dir, name)); err == nil && info.Mode().IsRegular() {
				path = filepath.Join(dir, name)
				break
			}
		}
		if path == "" {
			return nil, fmt.Errorf("%s: not part of this macOS version", name)
		}
	}
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=" + SystemPath, "LC_CTYPE=UTF-8", "TZ=UTC", "HOME=" + os.Getenv("HOME")}
	cmd.Dir = "/" // not where a user could have placed files
	cmd.WaitDelay = 2 * time.Second
	return cmd, nil
}

var own sync.Map

// IsOwn reports whether Run started the process with this number. Such
// processes are no evidence.
func IsOwn(pid int) bool {
	_, ok := own.Load(pid)
	return ok
}

// Run starts a program and waits for it. The result is filled as far as
// possible even if there is an error.
func Run(ctx context.Context, name string, args ...string) (Result, error) {
	return RunInput(ctx, nil, name, args...)
}

// RunInput is Run for a program that reads from standard input.
func RunInput(ctx context.Context, input []byte, name string, args ...string) (Result, error) {
	cmd, err := Command(ctx, name, args...)
	if err != nil {
		return Result{Code: -1}, err
	}
	if input != nil {
		cmd.Stdin = bytes.NewReader(input)
	}
	stdout, stderr := &limited{max: maxOutput}, &limited{max: 4096}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	if err = cmd.Start(); err == nil {
		own.Store(cmd.Process.Pid, true)
		err = cmd.Wait()
	}
	r := Result{Stdout: stdout.Bytes(), Stderr: stderr.String(), Code: -1}
	if cmd.ProcessState != nil {
		r.Code = cmd.ProcessState.ExitCode()
	}
	switch {
	case ctx.Err() != nil:
		return r, fmt.Errorf("%s: %w", name, ctx.Err())
	case errors.Is(err, fs.ErrNotExist):
		// Not wrapped: a missing tool is not missing evidence.
		return r, fmt.Errorf("%s: %v", name, err)
	case err != nil:
		if msg := strings.TrimSpace(stderr.String()); msg != "" {
			return r, fmt.Errorf("%s: %w: %s", name, err, msg)
		}
		return r, fmt.Errorf("%s: %w", name, err)
	case stdout.cut:
		return r, errors.New(name + ": output too long, cut off")
	}
	return r, nil
}

// limited keeps the first max bytes and drops the rest.
type limited struct {
	bytes.Buffer
	max int
	cut bool
}

func (l *limited) Write(p []byte) (int, error) {
	if room := l.max - l.Len(); len(p) > room {
		l.cut = true
		l.Buffer.Write(p[:max(room, 0)])
		return len(p), nil
	}
	return l.Buffer.Write(p)
}
