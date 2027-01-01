package evidence

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadFileStopsAtTheLimit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	os.WriteFile(p, []byte("0123456789"), 0o600)
	f, err := ReadFile(p, 4)
	if err != nil {
		t.Fatal(err)
	}
	if string(f.Data) != "0123" || !f.Truncated || f.Size != 10 {
		t.Errorf("got %q truncated=%v size=%d", f.Data, f.Truncated, f.Size)
	}
}

func TestReadTailKeepsTheEnd(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	os.WriteFile(p, []byte("0123456789"), 0o600)
	f, err := ReadTail(p, 4)
	if err != nil || string(f.Data) != "6789" || !f.Truncated {
		t.Errorf("got %+v, %v", f, err)
	}
}

func TestMissingFileStaysRecognisable(t *testing.T) {
	_, err := ReadFile(filepath.Join(t.TempDir(), "none"), 10)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("err = %v", err)
	}
}

func TestDirectoryIsRefused(t *testing.T) {
	if _, err := ReadFile(t.TempDir(), 10); err == nil {
		t.Error("want an error")
	}
}

func TestLinkLoopIsRefused(t *testing.T) {
	d := t.TempDir()
	os.Symlink(filepath.Join(d, "b"), filepath.Join(d, "a"))
	os.Symlink(filepath.Join(d, "a"), filepath.Join(d, "b"))
	if _, err := ReadFile(filepath.Join(d, "a"), 10); err == nil {
		t.Error("want an error")
	}
}

// asRoot applies the rules for root and makes dir the home of the
// person under investigation.
func asRoot(t *testing.T, dir string) {
	t.Helper()
	old := privileged
	privileged = true
	t.Cleanup(func() { privileged = old })
	t.Setenv("HOME", dir)
}

// Under sudo such a link would copy a file that only root can read into
// the output. It does not matter who owns the link: with a disk image, a
// user can make one that belongs to root.
func TestRootReadsOnlyFilesOfTheHomeOwner(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs files of two owners")
	}
	d := t.TempDir()
	asRoot(t, d)
	os.Symlink("/etc/hosts", filepath.Join(d, "link"))
	os.Symlink("/etc", filepath.Join(d, "dir"))
	paths := []string{"link", "dir/hosts"}
	if err := os.Link("/private/etc/hosts", filepath.Join(d, "hard")); err == nil {
		paths = append(paths, "hard")
	}
	for _, p := range paths {
		if _, err := ReadFile(filepath.Join(d, p), 1000); err == nil || errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%s: err = %v", p, err)
		}
	}
	if dir, err := OpenDir(filepath.Join(d, "dir")); err == nil {
		dir.Close()
		t.Error("a folder of another user is listed through a link")
	}
	own := filepath.Join(d, "own")
	os.WriteFile(own, []byte("x"), 0o600)
	os.Symlink(own, filepath.Join(d, "ownlink"))
	if f, err := ReadFile(filepath.Join(d, "ownlink"), 10); err != nil || !strings.HasSuffix(f.LinkTarget, "/own") {
		t.Errorf("own file: %+v, %v", f, err)
	}
	// Files of macOS are not under the control of the user.
	if f, err := ReadFile("/etc/hosts", 1000); err != nil || f.LinkTarget != "" {
		t.Errorf("system file: %+v, %v", f, err)
	}
}

// Without root nobody gains anything, and managed dotfiles (Nix) belong
// to root.
func TestUserFollowsLinksToForeignFiles(t *testing.T) {
	d := t.TempDir()
	t.Setenv("HOME", d)
	old := privileged
	privileged = false
	t.Cleanup(func() { privileged = old })
	os.Symlink("/etc/hosts", filepath.Join(d, "config"))
	f, err := ReadFile(filepath.Join(d, "config"), 1000)
	if err != nil || f.LinkTarget != "/private/etc/hosts" {
		t.Errorf("got %+v, %v", f, err)
	}
}

func TestSparseDatabaseIsNotCopied(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	src := filepath.Join(t.TempDir(), "x.db")
	os.WriteFile(src, nil, 0o600)
	os.Truncate(src, 1<<30)
	if _, err := OpenSQLite(context.Background(), src, "t"); err == nil || !strings.Contains(err.Error(), "not a SQLite database") {
		t.Errorf("err = %v", err)
	}
}

func TestDatabaseCannotAnswerTheCheckItself(t *testing.T) {
	src := filepath.Join(t.TempDir(), "x.db")
	execSQL(t, src, "CREATE TABLE t (a AS (1), b); CREATE VIRTUAL TABLE pragma_table_xinfo USING fts4(hidden)")
	if db, err := OpenSQLite(context.Background(), src, "t"); err == nil {
		db.Close()
		t.Error("computed column accepted")
	}
}

func TestSettingsOfTheCopy(t *testing.T) {
	src := filepath.Join(t.TempDir(), "x.db")
	makeTable(t, src)
	db, err := OpenSQLite(context.Background(), src, "t")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for name, want := range map[string]int{"trusted_schema": 0, "query_only": 1} {
		var got int
		db.QueryRow("PRAGMA " + name).Scan(&got)
		if got != want {
			t.Errorf("%s = %d, want %d", name, got, want)
		}
	}
	if err := db.QueryRow("SELECT length(zeroblob(100000000))").Scan(new(int)); err == nil {
		t.Error("a value of 100 MB was built")
	}
}

// TMPDIR can belong to the person under investigation.
func TestRootDoesNotUseTMPDIR(t *testing.T) {
	asRoot(t, t.TempDir())
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	dir, err := newCopyDir()
	if err != nil {
		t.Fatal(err)
	}
	defer removeCopy(dir)
	if filepath.Dir(dir) != "/private/tmp" {
		t.Errorf("copies go to %s", dir)
	}
}

func TestSQLiteCopyIsPrivateAndRemoved(t *testing.T) {
	if privileged {
		t.Skip("root does not use TMPDIR")
	}
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	src := filepath.Join(t.TempDir(), "x.db")
	makeTable(t, src)
	db, err := OpenSQLite(context.Background(), src, "t")
	if err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(tmp)
	if len(entries) != 1 {
		t.Fatalf("temp dir has %d entries", len(entries))
	}
	if info, _ := entries[0].Info(); info.Mode().Perm() != 0o700 {
		t.Errorf("mode %v", info.Mode())
	}
	db.Close()
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Error("the copy is still there after Close")
	}
}

func TestRemoveCopiesCleansUpAfterAnAbort(t *testing.T) {
	if privileged {
		t.Skip("root does not use TMPDIR")
	}
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	src := filepath.Join(t.TempDir(), "x.db")
	makeTable(t, src)
	db, err := OpenSQLite(context.Background(), src, "t")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	RemoveCopies()
	if entries, _ := os.ReadDir(tmp); len(entries) != 0 {
		t.Error("copies of private databases are left behind")
	}
}

func TestSQLiteRejects(t *testing.T) {
	for name, schema := range map[string]string{
		"missing table":    "CREATE TABLE other (a)",
		"view":             "CREATE VIEW t AS SELECT 1 AS a",
		"view other case":  "CREATE VIEW T AS SELECT 1 AS a",
		"virtual table":    "CREATE VIRTUAL TABLE t USING fts3(a)",
		"generated column": "CREATE TABLE t (a AS (1), b)",
	} {
		src := filepath.Join(t.TempDir(), "x.db")
		execSQL(t, src, schema)
		db, err := OpenSQLite(context.Background(), src, "t")
		if err == nil {
			db.Close()
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSQLiteCopyCannotBeWritten(t *testing.T) {
	src := filepath.Join(t.TempDir(), "x.db")
	makeTable(t, src)
	db, err := OpenSQLite(context.Background(), src, "t")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("INSERT INTO t VALUES (1)"); err == nil {
		t.Error("writing must fail")
	}
}

func TestExplainNamesFullDiskAccess(t *testing.T) {
	err := explain(&fs.PathError{Op: "open", Path: "/x", Err: errEPERM})
	if !strings.Contains(err.Error(), "Full Disk Access") || !errors.Is(err, fs.ErrPermission) {
		t.Errorf("err = %v", err)
	}
}

func TestMissingTargetOfASystemLinkIsNormal(t *testing.T) {
	d := t.TempDir()
	d, _ = filepath.EvalSymlinks(d)
	link := filepath.Join(d, "resolv.conf")
	os.Symlink("../gone/resolv.conf", link)
	if _, err := ReadFile(link, 10); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Errorf("link of the user: %v", err)
	}
	systemLinks[link] = "../gone/resolv.conf"
	defer delete(systemLinks, link)
	if _, err := ReadFile(link, 10); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("link of macOS: %v", err)
	}
	systemLinks[link] = "../other"
	if _, err := ReadFile(link, 10); errors.Is(err, fs.ErrNotExist) {
		t.Errorf("changed link: %v", err)
	}
}
