package evidence

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
	"time"

	"golang.org/x/sys/unix"
)

// Dir is an open directory.
type Dir struct {
	f *os.File
	// LinkTarget is the real path if the directory was reached through
	// a link that is not part of macOS.
	LinkTarget string
}

// OpenDir opens a directory under the same rules as a file.
func OpenDir(path string) (*Dir, error) {
	f, target, err := open(path, true)
	if err != nil {
		return nil, err
	}
	return &Dir{f: f, LinkTarget: target}, nil
}

// Close closes the directory.
func (d *Dir) Close() error { return d.f.Close() }

// Root gives access to everything below the directory. It does not
// follow links that lead out of it.
func (d *Dir) Root() (*os.Root, error) {
	root, err := os.OpenRoot(d.f.Name())
	if err != nil {
		return nil, explain(err)
	}
	a, err1 := root.Stat(".")
	b, err2 := d.f.Stat()
	if err := errors.Join(err1, err2); err != nil || !os.SameFile(a, b) {
		root.Close()
		return nil, errors.Join(err, fmt.Errorf("%s was replaced; not read", d.f.Name()))
	}
	return root, nil
}

// Entries describes at most max entries, sorted by name. It asks the
// open directory, so it does not matter if the path is swapped. more
// tells whether there are further entries.
func (d *Dir) Entries(max int) (infos []fs.FileInfo, more bool, err error) {
	names, err := d.f.Readdirnames(-1)
	sort.Strings(names)
	if len(names) > max {
		names, more = names[:max], true
	}
	for _, name := range names {
		var st unix.Stat_t
		if e := unix.Fstatat(int(d.f.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW); e != nil {
			if e != unix.ENOENT && err == nil { // not just deleted
				err = &fs.PathError{Op: "lstat", Path: d.f.Name() + "/" + name, Err: e}
			}
			continue
		}
		infos = append(infos, entry{name, st})
	}
	return infos, more, err
}

type entry struct {
	name string
	st   unix.Stat_t
}

func (e entry) Name() string       { return e.name }
func (e entry) Size() int64        { return e.st.Size }
func (e entry) ModTime() time.Time { return time.Unix(e.st.Mtim.Unix()) }
func (e entry) IsDir() bool        { return e.Mode().IsDir() }
func (e entry) Sys() any           { return nil }

func (e entry) Mode() fs.FileMode {
	mode := fs.FileMode(e.st.Mode & 0o777)
	for bit, m := range map[uint16]fs.FileMode{
		unix.S_ISUID: fs.ModeSetuid, unix.S_ISGID: fs.ModeSetgid, unix.S_ISVTX: fs.ModeSticky,
	} {
		if e.st.Mode&bit != 0 {
			mode |= m
		}
	}
	switch e.st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		mode |= fs.ModeDir
	case unix.S_IFLNK:
		mode |= fs.ModeSymlink
	case unix.S_IFIFO:
		mode |= fs.ModeNamedPipe
	case unix.S_IFSOCK:
		mode |= fs.ModeSocket
	case unix.S_IFCHR:
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case unix.S_IFBLK:
		mode |= fs.ModeDevice
	}
	return mode
}
