package output

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"net/url"

	_ "github.com/mattn/go-sqlite3"

	"github.com/plonxyz/triagectl/internal/models"
)

// SQLiteWriter writes artifacts to a SQLite database.
type SQLiteWriter struct {
	db *sql.DB
}

const schema = `
	CREATE TABLE artifacts (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		timestamp TEXT NOT NULL,
		collector_id TEXT NOT NULL,
		artifact_type TEXT NOT NULL,
		hostname TEXT NOT NULL,
		data TEXT NOT NULL,
		metadata TEXT NOT NULL,
		success BOOLEAN NOT NULL,
		error_message TEXT,
		requires_root BOOLEAN NOT NULL,
		source_path TEXT,
		collected_at TEXT NOT NULL,
		risk_score INTEGER DEFAULT 0,
		tags TEXT DEFAULT '[]',
		event_time TEXT
	);
	CREATE INDEX idx_collector_id ON artifacts(collector_id);
	CREATE INDEX idx_artifact_type ON artifacts(artifact_type);
	CREATE INDEX idx_hostname ON artifacts(hostname);
	CREATE INDEX idx_timestamp ON artifacts(timestamp);
	CREATE INDEX idx_event_time ON artifacts(event_time);

	CREATE TABLE collector_runs (
		collector_id TEXT PRIMARY KEY,
		started_at TEXT NOT NULL,
		duration_ms INTEGER NOT NULL,
		status TEXT NOT NULL,
		artifact_count INTEGER NOT NULL,
		message TEXT
	);`

// NewSQLiteWriter creates a new database in dir.
func NewSQLiteWriter(dir *Dir, name string) (*SQLiteWriter, error) {
	f, err := dir.Create(name)
	if err != nil {
		return nil, err
	}
	f.Close()
	path, err := dir.fixedPath(name)
	if err != nil {
		return nil, err
	}
	uri := "file:" + (&url.URL{Path: path}).EscapedPath() + "?mode=rw"
	db, err := sql.Open("sqlite3", uri)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err = db.Exec("PRAGMA user_version = 2; " + schema); err != nil {
		db.Close()
		return nil, err
	}
	return &SQLiteWriter{db: db}, nil
}

// inTx runs f in a transaction with a prepared statement.
func (w *SQLiteWriter) inTx(query string, f func(*sql.Stmt) error) error {
	tx, err := w.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() // no effect after Commit
	stmt, err := tx.Prepare(query)
	if err != nil {
		return err
	}
	defer stmt.Close()
	if err := f(stmt); err != nil {
		return err
	}
	return tx.Commit()
}

// WriteMany stores artifacts and sets their ID. If it fails, none of
// them is stored and none has an ID.
func (w *SQLiteWriter) WriteMany(artifacts []models.Artifact) error {
	ids := make([]int64, len(artifacts))
	err := w.inTx(`
		INSERT INTO artifacts (timestamp, collector_id, artifact_type, hostname, data, metadata,
			success, error_message, requires_root, source_path, collected_at, risk_score, tags, event_time)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, func(stmt *sql.Stmt) error {
		for i := range artifacts {
			a := &artifacts[i]
			metadata, err := json.Marshal(a.Metadata)
			if err != nil {
				return err
			}
			var event interface{} // NULL if the time is not known
			if a.EventTime != nil {
				event = formatTime(*a.EventTime)
			}
			res, err := stmt.Exec(formatTime(a.Timestamp), a.CollectorID, a.ArtifactType, a.Hostname,
				dataJSON(a.Data), string(metadata), a.Metadata.Success, a.Metadata.ErrorMessage,
				a.Metadata.RequiresRoot, a.Metadata.SourcePath, a.Metadata.CollectedAt, a.RiskScore, tagsJSON(a.Tags), event)
			if err != nil {
				return err
			}
			if ids[i], err = res.LastInsertId(); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for i, id := range ids {
		artifacts[i].ID = id
	}
	return nil
}

// UpdateScores stores what the analysis found out about artifacts that
// were written before.
func (w *SQLiteWriter) UpdateScores(artifacts []models.Artifact) error {
	return w.inTx("UPDATE artifacts SET risk_score = ?, tags = ? WHERE id = ?", func(stmt *sql.Stmt) error {
		for _, a := range artifacts {
			if a.ID == 0 || (a.RiskScore == 0 && len(a.Tags) == 0) {
				continue
			}
			if _, err := stmt.Exec(a.RiskScore, tagsJSON(a.Tags), a.ID); err != nil {
				return err
			}
		}
		return nil
	})
}

// WriteRun records how a collector ended and how many of its artifacts
// are in the database. Without it the database would not show that
// something is missing.
func (w *SQLiteWriter) WriteRun(r models.CollectionResult, stored int) error {
	var message interface{}
	if r.Error != nil {
		message = r.Error.Error()
	}
	_, err := w.db.Exec(`INSERT INTO collector_runs VALUES (?, ?, ?, ?, ?, ?)`,
		r.CollectorID, formatTime(r.StartedAt), r.Duration.Milliseconds(), r.Status(), stored, message)
	return err
}

func tagsJSON(tags []string) string {
	if len(tags) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(tags)
	return string(b)
}

// Close closes the database.
func (w *SQLiteWriter) Close() error { return w.db.Close() }

// PrintStats prints the number of artifacts per collector.
func (w *SQLiteWriter) PrintStats(out io.Writer) error {
	rows, err := w.db.Query("SELECT collector_id, count(*) FROM artifacts GROUP BY collector_id ORDER BY collector_id")
	if err != nil {
		return err
	}
	defer rows.Close()
	fmt.Fprintln(out, "\nCollection Statistics:")
	fmt.Fprintln(out, "=====================")
	total := 0
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return err
		}
		total += n
		fmt.Fprintf(out, "  %-25s: %d artifacts\n", id, n)
	}
	fmt.Fprintln(out, "---------------------")
	fmt.Fprintf(out, "  %-25s: %d artifacts\n", "TOTAL", total)
	return rows.Err()
}
