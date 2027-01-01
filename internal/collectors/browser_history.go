package collectors

import (
	"context"
	"database/sql"
	"path/filepath"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

type BrowserHistoryCollector struct{}

func (c *BrowserHistoryCollector) ID() string   { return "browser_history" }
func (c *BrowserHistoryCollector) Name() string { return "Browser History" }
func (c *BrowserHistoryCollector) Description() string {
	return "Collects browser history from Safari and Chrome (all profiles)"
}
func (c *BrowserHistoryCollector) RequiresRoot() bool { return false }

func (c *BrowserHistoryCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	home, err := userHome()
	if err != nil {
		return nil, err
	}
	var p problems
	q := newQuota()
	arts, err := c.safari(ctx, q, filepath.Join(home, "Library/Safari/History.db"))
	p.add(err)
	chrome := p.folder(filepath.Join(home, "Library/Application Support/Google/Chrome"))
	for _, name := range p.untilTimeout(ctx, chrome, func(name string) bool {
		return name == "Default" || name == "Guest Profile" || strings.HasPrefix(name, "Profile ")
	}) {
		visits, err := c.chrome(ctx, q, filepath.Join(chrome.path, name, "History"))
		p.add(err)
		arts = append(arts, visits...)
	}
	return arts, p.err()
}

func (c *BrowserHistoryCollector) safari(ctx context.Context, q *quota, path string) ([]models.Artifact, error) {
	return queryRows(ctx, q, database{path, []string{"history_visits", "history_items"}, []string{`
		SELECT i.url, v.title, CAST(v.visit_time AS REAL), i.visit_count
		FROM history_visits v LEFT JOIN history_items i ON v.history_item = i.id
		ORDER BY v.visit_time DESC`},
		func(rows *sql.Rows) (models.Artifact, error) {
			var url, title sql.NullString
			var visit sql.NullFloat64
			var count sql.NullInt64
			if err := rows.Scan(&url, &title, &visit, &count); err != nil {
				return models.Artifact{}, err
			}
			data := map[string]interface{}{"url": url.String, "title": title.String, "visit_count": count.Int64}
			a := artifact(c, "safari_history", path, nil, data)
			if visit.Valid {
				t := macTime(visit.Float64)
				a.EventTime = &t
				data["visit_time"] = utc(t)
			}
			return a, nil
		}})
}

func (c *BrowserHistoryCollector) chrome(ctx context.Context, q *quota, path string) ([]models.Artifact, error) {
	profile := filepath.Base(filepath.Dir(path))
	return queryRows(ctx, q, database{path, []string{"urls"}, []string{`
		SELECT url, title, visit_count, CAST(last_visit_time AS INTEGER) FROM urls ORDER BY last_visit_time DESC`},
		func(rows *sql.Rows) (models.Artifact, error) {
			var url, title sql.NullString
			var count, last sql.NullInt64
			if err := rows.Scan(&url, &title, &count, &last); err != nil {
				return models.Artifact{}, err
			}
			data := map[string]interface{}{
				"url": url.String, "title": title.String, "visit_count": count.Int64, "profile": profile,
			}
			a := artifact(c, "chrome_history", path, nil, data)
			if last.Int64 > 0 {
				// microseconds since 1601-01-01 UTC
				t := time.Unix(last.Int64/1e6-11644473600, last.Int64%1e6*1000).UTC()
				a.EventTime = &t
				data["last_visit_time"] = utc(t)
			}
			return a, nil
		}})
}
