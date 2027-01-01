package evidence

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// foreignHome makes a directory of another user the home directory. The
// files of this test then look like files of root in the home directory
// of a user.
func foreignHome(t *testing.T) string {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("/private/tmp belongs to root")
	}
	d, err := os.MkdirTemp("/private/tmp", "triagectl-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	asRoot(t, "/private/tmp")
	old := settled
	settled = 0
	t.Cleanup(func() { settled = old })
	return d
}

// Each new or removed hard link changes the ctime. Somebody who plays
// with links right now must not get through.
func TestFileWithARecentChangeIsRefused(t *testing.T) {
	d := foreignHome(t)
	p := filepath.Join(d, "f")
	os.WriteFile(p, []byte("x"), 0o600)
	settled = time.Minute
	if _, err := ReadFile(p, 100); err == nil {
		t.Error("the file was read")
	}
}

// "sudo bash" keeps HOME and leaves a .bash_history that belongs to
// root. That is evidence, and without a link nobody was led astray.
func TestFileOfAnotherOwnerIsReadIfNoLinkIsInvolved(t *testing.T) {
	d := foreignHome(t)
	p := filepath.Join(d, ".bash_history")
	os.WriteFile(p, []byte("whoami\n"), 0o600)
	if f, err := ReadFile(p, 100); err != nil || string(f.Data) != "whoami\n" {
		t.Errorf("got %+v, %v", f, err)
	}
	dir, err := OpenDir(d)
	if err != nil {
		t.Fatalf("folder: %v", err)
	}
	dir.Close()

	os.Link(p, filepath.Join(d, "hard"))
	os.Mkdir(filepath.Join(d, "sub"), 0o700)
	os.WriteFile(filepath.Join(d, "sub/f"), nil, 0o600)
	os.Symlink(filepath.Join(d, "sub"), filepath.Join(d, "link"))
	for _, name := range []string{"hard", "link/f"} {
		if _, err := ReadFile(filepath.Join(d, name), 100); err == nil {
			t.Errorf("%s was read", name)
		}
	}
	if dir, err := OpenDir(filepath.Join(d, "link")); err == nil {
		dir.Close()
		t.Error("a folder of another owner is listed through a link")
	}
}

// SQLite ignores such journals, so the owner of the database notices
// nothing. They must not hide the entries.
func TestBadJournalDoesNotCostTheDatabase(t *testing.T) {
	for name, plant := range map[string]func(p string){
		"dangling": func(p string) { os.Symlink("/gone", p+"-wal") },
		"sparse":   func(p string) { os.WriteFile(p+"-journal", nil, 0o600); os.Truncate(p+"-journal", maxDatabase) },
		"locked":   func(p string) { os.WriteFile(p+"-wal", []byte("x"), 0) },
	} {
		t.Run(name, func(t *testing.T) {
			if name == "locked" && os.Geteuid() == 0 {
				t.Skip("root can read everything")
			}
			p := filepath.Join(t.TempDir(), "x.db")
			makeTable(t, p)
			plant(p)
			db, err := OpenSQLite(context.Background(), p, "t")
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if db.Problem == nil || !strings.Contains(db.Problem.Error(), "x.db-") {
				t.Errorf("problem = %v", db.Problem)
			}
		})
	}
}

func TestStoppedCopyNamesTheFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "x.db")
	makeTable(t, p)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := OpenSQLite(ctx, p, "t"); err == nil || !strings.Contains(err.Error(), p) {
		t.Errorf("err = %v", err)
	}
}

func TestWithoutTMPDIRTheCopyGoesToTmp(t *testing.T) {
	t.Setenv("TMPDIR", "/var/gone")
	dir, err := newCopyDir()
	if err != nil || filepath.Dir(dir) != "/private/tmp" {
		t.Errorf("%q, %v", dir, err)
	}
	removeCopy(dir)
}
