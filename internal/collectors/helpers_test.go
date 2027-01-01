package collectors

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

const macEpochUnix = 978307200 // 2001-01-01 UTC

// fakeHome points HOME at an empty directory and the local time zone at
// a place that is far from UTC, so that mixed-up zones show.
func fakeHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	old := time.Local
	time.Local = time.FixedZone("TEST", -6*3600)
	t.Cleanup(func() { time.Local = old })
	return home
}

func write(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func makeDB(t *testing.T, path, schema string, inserts ...[]any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite3", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(schema); err != nil {
		t.Fatal(err)
	}
	for _, in := range inserts {
		if _, err := db.Exec(in[0].(string), in[1:]...); err != nil {
			t.Fatal(err)
		}
	}
}

type result struct {
	arts []models.Artifact
	err  error
}

// collect fails the test if the collector does not come back: a hostile
// file must never be able to stop a collection.
func collect(t *testing.T, c Collector) result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ch := make(chan result, 1)
	go func() {
		a, err := c.Collect(ctx)
		ch <- result{a, err}
	}()
	select {
	case r := <-ch:
		return r
	case <-time.After(8 * time.Second):
		t.Fatalf("%s hangs", c.ID())
		return result{}
	}
}

func values(arts []models.Artifact, typ, key string) []string {
	var out []string
	for _, a := range arts {
		if a.ArtifactType == typ {
			s, _ := a.Data[key].(string)
			out = append(out, s)
		}
	}
	return out
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}
