// Package evidence reads files that belong to the user under
// investigation. Such a file can be a trap: a FIFO that never ends, a
// link to a device, or a link to a file that only root may read.
package evidence

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// privileged tells whether the person under investigation could use
// triagectl to reach files that they cannot read themselves.
var privileged = os.Geteuid() == 0

// File is the content of an evidence file.
type File struct {
	Data      []byte
	Size      int64 // size on disk, can be larger than Data
	Truncated bool
	ModTime   time.Time
	// LinkTarget is the real path if the file was reached through a
	// link that is not part of macOS.
	LinkTarget string
}

// ReadFile returns at most max bytes from the start of a regular file.
func ReadFile(path string, max int64) (*File, error) { return read(path, max, false) }

// ReadTail returns at most max bytes from the end of a regular file.
func ReadTail(path string, max int64) (*File, error) { return read(path, max, true) }

func read(path string, max int64, tail bool) (*File, error) {
	f, target, err := open(path, false)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if tail && info.Size() > max {
		if _, err := f.Seek(-max, io.SeekEnd); err != nil {
			return nil, err
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, max))
	if err != nil {
		return nil, explain(err)
	}
	return &File{
		Data: data, Size: info.Size(), Truncated: info.Size() > max,
		ModTime: info.ModTime(), LinkTarget: target,
	}, nil
}

// open opens a regular file or a directory for reading and never blocks.
// It also returns the real path if the user led it somewhere else with
// a link.
//
// Under root, a user could have files copied that the user cannot read:
// with a symbolic link, with a hard link, or with a link that belongs to
// root on a disk image of their own. So below the home directory, a file
// must belong to the owner of that directory, or it must be certain that
// no link is involved: "sudo bash" leaves a .bash_history of root. Only
// the opened file counts, because every part of the path can be swapped
// at any time.
func open(path string, directory bool) (*os.File, string, error) {
	target := ""
	f, err := openWithoutLinks(path, directory)
	linked := errors.Is(err, unix.ELOOP)
	if linked {
		// The path contains a link. Resolve it step by step, then open
		// the result, again without links.
		var real string
		var byUser bool
		if real, byUser, err = resolve(path); err == nil {
			f, err = openWithoutLinks(real, directory)
		}
		if byUser {
			target = real
		}
	}
	if err != nil {
		return nil, "", explain(err)
	}
	if err := checkOwner(f, path, linked); err != nil {
		f.Close()
		return nil, "", err
	}
	return f, target, nil
}

func openWithoutLinks(path string, directory bool) (*os.File, error) {
	flags, kind := unix.O_RDONLY|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOFOLLOW_ANY, uint16(unix.S_IFREG)
	if directory {
		flags, kind = flags|unix.O_DIRECTORY, unix.S_IFDIR
	}
	fd, err := unix.Open(path, flags, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Close(fd)
		return nil, &fs.PathError{Op: "stat", Path: path, Err: err}
	}
	if st.Mode&unix.S_IFMT != kind {
		unix.Close(fd)
		return nil, fmt.Errorf("%s is not a regular file; not read", path)
	}
	return os.NewFile(uintptr(fd), path), nil
}

func checkOwner(f *os.File, path string, linked bool) error {
	if !privileged {
		return nil
	}
	home, err := UserHome()
	if err != nil {
		return err
	}
	if rel, err := filepath.Rel(home, path); err != nil || rel == ".." || strings.HasPrefix(rel, "../") {
		return nil
	}
	var file, dir unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &file); err != nil {
		return err
	}
	if err := unix.Stat(home, &dir); err != nil {
		return err
	}
	if file.Uid == dir.Uid || (!linked && (file.Mode&unix.S_IFMT == unix.S_IFDIR || onlyLink(file, path))) {
		return nil // a directory cannot have hard links
	}
	return fmt.Errorf("%s (%s) belongs to user %d, not to the owner of %s, and it cannot be ruled out that a link is involved; not read", path, f.Name(), file.Uid, home)
}

// settled is how long ago the last change of a file must be, so that
// nobody is playing with hard links: each new or removed one changes
// the ctime, which only root can set back.
var settled = 10 * time.Second

// onlyLink reports whether path is the only name of a file and contains
// no symbolic link. It looks more than once, because a new name can be
// visible shortly before the link count is right.
func onlyLink(file unix.Stat_t, path string) bool {
	const nofollowAny = 0x800 // AT_SYMLINK_NOFOLLOW_ANY
	for range 10 {
		var st unix.Stat_t
		err := unix.Fstatat(unix.AT_FDCWD, path, &st, nofollowAny)
		if err != nil || st.Dev != file.Dev || st.Ino != file.Ino || st.Nlink != 1 ||
			time.Since(time.Unix(st.Ctim.Unix())) < settled {
			return false
		}
		time.Sleep(time.Millisecond)
	}
	return true
}

// UserHome returns the home directory even if HOME is not set, which is
// normal for a program started by launchd or by an MDM agent.
func UserHome() (string, error) {
	if h := os.Getenv("HOME"); h != "" {
		return h, nil
	}
	u, err := user.Current()
	if err != nil {
		return "", err
	}
	if u.HomeDir == "" {
		return "", errors.New("no home directory")
	}
	return u.HomeDir, nil
}

// systemLinks are part of every macOS. Without a network, the target of
// the last one is missing.
var systemLinks = map[string]string{
	"/etc": "private/etc", "/tmp": "private/tmp", "/var": "private/var",
	"/private/etc/resolv.conf": "../var/run/resolv.conf",
}

// resolve follows all links in path. byUser tells whether one of them
// is not part of macOS. Only a missing file is reported as "does not
// exist"; a link that leads nowhere is a trace.
func resolve(path string) (real string, byUser bool, err error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", false, err
	}
	split := func(p string) []string {
		return strings.FieldsFunc(p, func(r rune) bool { return r == '/' })
	}
	real, todo := "/", split(abs)
	// As long as at least rest parts are left, they come from a link.
	rest := math.MaxInt
	for links := 0; len(todo) > 0; {
		part := todo[0]
		todo = todo[1:]
		switch part {
		case ".":
			continue
		case "..":
			real = filepath.Dir(real)
			continue
		}
		next := filepath.Join(real, part)
		var st unix.Stat_t
		if err := unix.Lstat(next, &st); err != nil {
			if err == unix.ENOENT && byUser && len(todo) >= rest {
				return "", byUser, fmt.Errorf("%s is a link or lies behind one, but the target is missing: %s", path, next)
			}
			return "", byUser, &fs.PathError{Op: "lstat", Path: next, Err: err}
		}
		if st.Mode&unix.S_IFMT != unix.S_IFLNK {
			real = next
			continue
		}
		if links++; links > 32 {
			return "", byUser, &fs.PathError{Op: "open", Path: path, Err: unix.ELOOP}
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", byUser, err
		}
		byUser = byUser || systemLinks[next] != target
		rest = min(rest, len(todo))
		if filepath.IsAbs(target) {
			real = "/"
		}
		todo = append(split(target), todo...)
	}
	return real, byUser, nil
}

// hinted is an error that already says what the reader can do.
type hinted struct {
	error
	hint string
}

func (h *hinted) Error() string { return h.error.Error() + " (" + h.hint + ")" }
func (h *hinted) Unwrap() error { return h.error }

// explain adds what the reader can do about a refused access.
func explain(err error) error {
	switch {
	case errors.As(err, new(*hinted)):
		return err
	case errors.Is(err, unix.EPERM):
		return &hinted{err, "blocked by macOS: the program that starts triagectl needs Full Disk Access"}
	case errors.Is(err, unix.EACCES):
		return &hinted{err, "run triagectl with sudo"}
	}
	return err
}

// Explain is explain for errors from other packages.
func Explain(err error) error { return explain(err) }
