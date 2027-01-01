package evidence

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mattn/go-sqlite3"
	"golang.org/x/sys/unix"
)

const (
	driverName  = "sqlite3_evidence"
	maxDatabase = 2 << 30   // with its journals
	reserve     = 200 << 20 // free space that a copy must leave on the disk
	maxValue    = 16 << 20  // longest text or blob SQLite may build
)

func init() {
	sql.Register(driverName, &sqlite3.SQLiteDriver{
		ConnectHook: func(c *sqlite3.SQLiteConn) error {
			c.SetLimit(sqlite3.SQLITE_LIMIT_LENGTH, maxValue)
			for _, q := range []string{
				"PRAGMA trusted_schema=OFF", "PRAGMA cell_size_check=ON",
				"PRAGMA mmap_size=0", "PRAGMA query_only=ON",
			} {
				if _, err := c.Exec(q, nil); err != nil {
					return err
				}
			}
			return nil
		},
	})
}

// DB is a private copy of an evidence database.
type DB struct {
	*sql.DB
	// Problem says why entries can be missing although the database can
	// be read.
	Problem error
	dir     string
}

// Close closes the database and removes the copy.
func (d *DB) Close() error {
	return errors.Join(d.DB.Close(), removeCopy(d.dir))
}

// OpenSQLite copies a database together with its write-ahead log and
// opens the copy. Each name in tables must be an ordinary table: a view
// or a generated column would run SQL that the owner of the file chose.
func OpenSQLite(ctx context.Context, path string, tables ...string) (*DB, error) {
	dir, err := newCopyDir()
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*DB, error) {
		removeCopy(dir)
		return nil, err
	}
	dst := filepath.Join(dir, "copy.db")
	problem, err := copyDatabase(ctx, path, dst)
	if err != nil {
		return fail(err)
	}
	conn, err := sql.Open(driverName, "file:"+(&url.URL{Path: dst}).EscapedPath()+"?mode=rw")
	if err != nil {
		return fail(err)
	}
	conn.SetMaxOpenConns(1)
	db := &DB{DB: conn, Problem: problem, dir: dir}
	for _, t := range tables {
		if err := checkTable(ctx, conn, t); err != nil {
			db.Close()
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	return db, nil
}

func checkTable(ctx context.Context, db *sql.DB, name string) error {
	var typ, def string
	err := db.QueryRowContext(ctx,
		"SELECT type, coalesce(sql,'') FROM sqlite_master WHERE name = ? COLLATE NOCASE AND type IN ('table','view')", name).Scan(&typ, &def)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("table %s not found", name)
	}
	if err != nil {
		return err
	}
	if typ != "table" || strings.HasPrefix(strings.ToUpper(strings.Join(strings.Fields(def), " ")), "CREATE VIRTUAL") {
		return fmt.Errorf("%s is a %s with its own SQL, not an ordinary table; not read", name, typ)
	}
	// Not the function pragma_table_xinfo: a table of that name in the
	// file would answer instead. name is one of ours.
	rows, err := db.QueryContext(ctx, `PRAGMA main.table_xinfo("`+name+`")`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid, column, typ, notNull, def, pk any
		var hidden int
		if err := rows.Scan(&cid, &column, &typ, &notNull, &def, &pk, &hidden); err != nil {
			return err
		}
		if hidden != 0 { // 2 or 3 for generated columns
			return fmt.Errorf("table %s has computed columns; not read", name)
		}
	}
	return rows.Err()
}

// copyDatabase copies the main file and its journals. If the database
// is written to meanwhile, the parts do not fit together, so it tries
// again. A journal that cannot be read is only a problem: SQLite itself
// ignores it in some cases, so its owner could hide the database with it.
func copyDatabase(ctx context.Context, src, dst string) (problem, err error) {
	suffixes := []string{"", "-wal", "-journal"}
	state := func() (s string) {
		for _, suf := range suffixes {
			if info, err := os.Stat(src + suf); err == nil {
				s += fmt.Sprintf("%s:%d:%s;", suf, info.Size(), info.ModTime().Format(time.RFC3339Nano))
			}
		}
		return s
	}
	for try := 1; ; try++ {
		before := state()
		left := int64(maxDatabase)
		problem = nil
		for _, suf := range suffixes {
			os.Remove(dst + suf)
			n, err := copyFile(ctx, src+suf, dst+suf, left)
			switch {
			case err == nil:
				left -= n
			case suf == "" || ctx.Err() != nil:
				return nil, err
			case !errors.Is(err, fs.ErrNotExist):
				os.Remove(dst + suf)
				problem = errors.Join(problem, fmt.Errorf("the newest entries can be missing: %w", err))
			}
		}
		if state() == before {
			return problem, nil
		}
		if try == 3 {
			return errors.Join(problem, fmt.Errorf("%s was changed while it was copied; entries can be missing", src)), nil
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// copying lets only one copy run at a time, so that each one sees how
// much space the others have left.
var copying = make(chan struct{}, 1)

// copyFile refuses a file that is no database or too large before it
// writes anything: an empty file of 4 GB costs its owner nothing.
func copyFile(ctx context.Context, src, dst string, max int64) (int64, error) {
	in, _, err := open(src, false)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	info, err := in.Stat()
	if err != nil {
		return 0, err
	}
	if info.Size() > max {
		return 0, fmt.Errorf("%s has %d bytes, more than the limit; not read", src, info.Size())
	}
	if strings.HasSuffix(dst, ".db") {
		const magic = "SQLite format 3\x00"
		head := make([]byte, len(magic))
		if _, err := in.ReadAt(head, 0); err != nil && err != io.EOF {
			return 0, explain(err)
		}
		if string(head) != magic {
			return 0, fmt.Errorf("%s is not a SQLite database", src)
		}
	}
	select {
	case copying <- struct{}{}:
		defer func() { <-copying }()
	case <-ctx.Done():
		return 0, fmt.Errorf("copying %s: %w", src, ctx.Err())
	}
	// The errors of the copy are not wrapped: "does not exist" would
	// look as if the evidence did not exist.
	var disk unix.Statfs_t
	if err := unix.Statfs(filepath.Dir(dst), &disk); err != nil {
		return 0, fmt.Errorf("copying %s: %v", src, err)
	}
	if free := int64(disk.Bavail) * int64(disk.Bsize); free < info.Size()+reserve {
		return 0, fmt.Errorf("%s has %d bytes, and only %d are free for a copy; not read", src, info.Size(), free)
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return 0, fmt.Errorf("copying %s: %v", src, err)
	}
	n, err := io.Copy(out, io.LimitReader(ctxReader{ctx, in}, max))
	if err = errors.Join(err, out.Close()); err != nil {
		return n, fmt.Errorf("copying %s: %w", src, err)
	}
	return n, nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

var copies struct {
	sync.Mutex
	dirs map[string]bool
}

func newCopyDir() (string, error) {
	// TMPDIR can belong to the user under investigation, who could then
	// swap the directory. Nobody can do that in /private/tmp.
	dir, err := "", error(nil)
	if !privileged {
		dir, err = os.MkdirTemp("", "triagectl-")
	}
	if dir == "" { // as root, or TMPDIR does not exist
		dir, err = os.MkdirTemp("/private/tmp", "triagectl-")
	}
	if err != nil {
		return "", fmt.Errorf("no place for a copy: %v", err)
	}
	copies.Lock()
	defer copies.Unlock()
	if copies.dirs == nil {
		copies.dirs = map[string]bool{}
	}
	copies.dirs[dir] = true
	return dir, nil
}

func removeCopy(dir string) error {
	copies.Lock()
	defer copies.Unlock()
	delete(copies.dirs, dir)
	return os.RemoveAll(dir)
}

// RemoveCopies removes every copy that is still there. It is for the
// end of the program, when a collector may have been given up.
func RemoveCopies() {
	copies.Lock()
	defer copies.Unlock()
	for dir := range copies.dirs {
		os.RemoveAll(dir)
	}
	copies.dirs = nil
}
