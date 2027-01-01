package evidence

import (
	"database/sql"
	"testing"

	"golang.org/x/sys/unix"
)

const errEPERM = unix.EPERM

func execSQL(t *testing.T, path, q string) {
	t.Helper()
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(q); err != nil {
		t.Fatal(err)
	}
}

func makeTable(t *testing.T, path string) { execSQL(t, path, "CREATE TABLE t (a)") }
