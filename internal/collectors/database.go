package collectors

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/plonxyz/triagectl/internal/evidence"
	"github.com/plonxyz/triagectl/internal/models"
)

// dbTimeout is the limit for one database, so that a hostile one leaves
// time for the others.
var dbTimeout = 20 * time.Second

// database is a source that is read with one query. If there are
// several queries, they are for different versions of macOS, and the
// first one that works counts.
type database struct {
	path    string
	tables  []string
	queries []string // newest rows first
	row     func(*sql.Rows) (models.Artifact, error)
}

// queryRows reads a private copy of a database. It returns what it has
// together with what went wrong. A row that cannot be read does not
// stop the others.
func queryRows(ctx context.Context, q *quota, db database) ([]models.Artifact, error) {
	ctx, cancel := context.WithTimeout(ctx, dbTimeout)
	defer cancel()
	type result struct {
		arts []models.Artifact
		left quota
		err  error
	}
	mine := q.source()
	before := *mine
	finished := make(chan result, 1)
	go func() {
		var r result
		defer func() {
			if p := recover(); p != nil {
				r.err = fmt.Errorf("%s: internal error: %v", db.path, p)
			}
			r.left = *mine
			finished <- r
		}()
		r.arts, r.err = db.read(ctx, mine)
	}()
	done := func(r result) ([]models.Artifact, error) {
		q.rows -= before.rows - r.left.rows
		q.text -= before.text - r.left.text
		return r.arts, r.err
	}
	select {
	case r := <-finished:
		return done(r)
	case <-ctx.Done():
	}
	// SQLite reads the schema of a file before a query can be stopped,
	// and a crafted schema never ends. Such a reader is left behind.
	select {
	case r := <-finished:
		return done(r)
	case <-time.After(time.Second):
		return nil, fmt.Errorf("%s: gave up, the database does not answer: %w", db.path, ctx.Err())
	}
}

func (d database) read(ctx context.Context, q *quota) ([]models.Artifact, error) {
	conn, err := evidence.OpenSQLite(ctx, d.path, d.tables...)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	var rows *sql.Rows
	for _, query := range d.queries {
		if rows, err = conn.QueryContext(ctx, query); err == nil {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("%s: %w", d.path, err)
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", d.path, err)
	}
	values, ptrs := make([]any, len(columns)), make([]any, len(columns))
	for i := range values {
		ptrs[i] = &values[i]
	}

	var arts []models.Artifact
	var p problems
	p.add(conn.Problem)
	bad := 0
	for rows.Next() {
		n := 0
		if err := rows.Scan(ptrs...); err == nil {
			for _, v := range values {
				switch v := v.(type) {
				case string:
					n += len(v)
				case []byte:
					n += len(v)
				}
			}
		}
		if !q.take(int64(n)) {
			p.add(fmt.Errorf("%s has more entries; only the newest %d were kept", d.path, len(arts)))
			return arts, p.err()
		}
		a, err := d.row(rows)
		if err != nil {
			if bad++; bad == 1 {
				p.add(fmt.Errorf("%s: an entry cannot be read: %w", d.path, err))
			}
			continue
		}
		arts = append(arts, a)
	}
	if err := rows.Err(); err != nil {
		p.add(fmt.Errorf("%s: stopped after %d entries: %w", d.path, len(arts), err))
	}
	return arts, p.err()
}
