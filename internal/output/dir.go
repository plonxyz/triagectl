// Package output writes the collected artifacts.
package output

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"golang.org/x/sys/unix"
)

// Dir is the directory of one collection. Only the user who runs
// triagectl can read it. Everything is done relative to the open
// directory, so nobody can redirect files by swapping it: as root, the
// parent can belong to the person under investigation.
type Dir struct {
	Path    string
	root    *os.Root
	parents []*os.Root             // created by us, the innermost first
	files   map[string]fs.FileInfo // created by us
	owned   bool                   // the volume knows owners
}

// CreateDir creates the directory name below parent, or name-2, name-3
// and so on if it already exists. Missing parents are created as well.
func CreateDir(parent, name string) (*Dir, error) {
	existing := filepath.Clean(parent)
	var missing []string
	for {
		_, err := os.Stat(existing)
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		missing = append(missing, filepath.Base(existing))
		existing = filepath.Dir(existing)
	}
	top, err := os.OpenRoot(existing)
	if err != nil {
		return nil, err
	}
	defer func() { top.Close() }()
	d := &Dir{files: map[string]fs.FileInfo{}}
	done := false
	defer func() {
		if !done {
			d.Close()
		}
	}()

	for _, part := range slices.Backward(missing) {
		err := top.Mkdir(part, 0o700)
		if err != nil && !errors.Is(err, fs.ErrExist) { // another run can be faster
			return nil, err
		}
		next, openErr := top.OpenRoot(part)
		if openErr != nil {
			return nil, openErr
		}
		if err == nil {
			if _, err := secure(next, false); err != nil {
				next.Close()
				return nil, err
			}
			own, err := next.OpenRoot(".")
			if err != nil {
				next.Close()
				return nil, err
			}
			d.parents = append([]*os.Root{own}, d.parents...)
		}
		top.Close()
		top = next
	}

	free := name
	for i := 2; ; i++ {
		if err = top.Mkdir(free, 0o700); err == nil {
			break
		}
		if !errors.Is(err, fs.ErrExist) || i > 99 {
			return nil, err
		}
		free = fmt.Sprintf("%s-%d", name, i)
	}
	if d.root, err = top.OpenRoot(free); err != nil {
		return nil, err
	}
	d.Path = filepath.Join(parent, free)
	if d.owned, err = secure(d.root, true); err != nil {
		return nil, err
	}
	done = true
	return d, nil
}

// secure makes sure that a directory is the one that was just created
// and that nobody else can use it. A folder can pass rights on to
// everything that is created in it (ACL); they are removed. Volumes
// without owners, such as a USB stick with exFAT, cannot be protected.
func secure(root *os.Root, empty bool) (owned bool, err error) {
	f, err := root.Open(".")
	if err != nil {
		return false, err
	}
	defer f.Close()
	var volume unix.Statfs_t
	if err := unix.Fstatfs(int(f.Fd()), &volume); err != nil {
		return false, err
	}
	typ := unix.ByteSliceToString(volume.Fstypename[:])
	if (typ != "apfs" && typ != "hfs") || volume.Flags&unix.MNT_IGNORE_OWNERSHIP != 0 {
		return false, nil
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return false, err
	}
	if int(st.Uid) != os.Geteuid() || st.Mode&0o077 != 0 {
		return false, fmt.Errorf("%s was replaced while triagectl is running", root.Name())
	}
	if err := removeACL(f); err != nil {
		return false, fmt.Errorf("removing inherited rights of %s: %w", root.Name(), err)
	}
	if empty {
		if names, err := f.Readdirnames(1); err != io.EOF {
			return false, fmt.Errorf("%s is not empty, somebody else uses it: %q, %v", root.Name(), names, err)
		}
	}
	return true, nil
}

// Create creates a new file. It fails if name already exists.
func (d *Dir) Create(name string) (*os.File, error) {
	f, err := d.root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, err
	}
	if d.files[name], err = f.Stat(); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// fixedPath returns a path to a file in this directory for SQLite,
// which cannot use an open directory. On volumes of macOS it goes
// through the number of the directory and stays right if somebody
// renames or swaps it. Other volumes have only the ordinary path.
func (d *Dir) fixedPath(name string) (string, error) {
	inside, err := d.root.Stat(name)
	if err != nil {
		return "", err
	}
	dir, err := d.root.Open(".")
	if err != nil {
		return "", err
	}
	defer dir.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(dir.Fd()), &st); err != nil {
		return "", err
	}
	for _, base := range []string{fmt.Sprintf("/.vol/%d/%d", st.Dev, st.Ino), d.Path} {
		path := filepath.Join(base, name)
		if info, err := os.Lstat(path); err == nil && os.SameFile(inside, info) {
			return path, nil
		}
	}
	return "", fmt.Errorf("%s was replaced while triagectl is running", d.Path)
}

// GiveTo makes another user the owner of everything that was created
// here, including new parents. It must be the last step. Nothing else
// can be in the directory that could be given away by mistake. On a
// volume without owners there is nothing to do.
func (d *Dir) GiveTo(uid, gid int) error {
	if !d.owned {
		return nil
	}
	return d.handOver(func(f *os.File) error { return f.Chown(uid, gid) })
}

func (d *Dir) handOver(give func(*os.File) error) error {
	one := func(root *os.Root, name string, want fs.FileInfo) error {
		f, err := root.Open(name)
		if err != nil {
			return err
		}
		defer f.Close()
		if want != nil {
			if info, err := f.Stat(); err != nil || !os.SameFile(info, want) {
				return errors.Join(err, fmt.Errorf("%s was replaced", name))
			}
		}
		return give(f)
	}
	for name, info := range d.files {
		if err := one(d.root, name, info); err != nil {
			return err
		}
	}
	// The directories come last: now the new owner gets in.
	for _, root := range append([]*os.Root{d.root}, d.parents...) {
		if err := one(root, ".", nil); err != nil {
			return err
		}
	}
	return nil
}

// Close closes the directory.
func (d *Dir) Close() error {
	for _, p := range d.parents {
		p.Close()
	}
	if d.root == nil {
		return nil
	}
	return d.root.Close()
}
