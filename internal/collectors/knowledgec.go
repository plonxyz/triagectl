package collectors

import (
	"context"
	"database/sql"
	"path/filepath"

	"github.com/plonxyz/triagectl/internal/models"
)

type KnowledgeCCollector struct{}

func (c *KnowledgeCCollector) ID() string   { return "knowledgec" }
func (c *KnowledgeCCollector) Name() string { return "KnowledgeC Database" }
func (c *KnowledgeCCollector) Description() string {
	return "Collects app usage and screen time data"
}
func (c *KnowledgeCCollector) RequiresRoot() bool { return false }

func (c *KnowledgeCCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	home, err := userHome()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(home, "Library/Application Support/Knowledge/knowledgeC.db")
	var p problems
	// The CAST stops the driver from turning the columns into times by
	// itself, with the wrong epoch.
	arts, err := queryRows(ctx, newQuota(), database{path, []string{"ZOBJECT"}, []string{`
		SELECT ZVALUESTRING, CAST(ZSTARTDATE AS REAL), CAST(ZENDDATE AS REAL)
		FROM ZOBJECT WHERE ZSTREAMNAME = '/app/usage' AND ZVALUESTRING IS NOT NULL
		ORDER BY ZSTARTDATE DESC`},
		func(rows *sql.Rows) (models.Artifact, error) {
			var app string
			var start, end sql.NullFloat64
			if err := rows.Scan(&app, &start, &end); err != nil {
				return models.Artifact{}, err
			}
			data := map[string]interface{}{"app_name": app}
			a := artifact(c, "app_usage", path, nil, data)
			if start.Valid {
				t := macTime(start.Float64)
				a.EventTime = &t
				data["start_time"] = utc(t)
			}
			if end.Valid {
				data["end_time"] = utc(macTime(end.Float64))
			}
			if d := end.Float64 - start.Float64; start.Valid && end.Valid && d > 0 {
				data["duration_seconds"] = int64(d)
			}
			return a, nil
		}})
	p.add(err)
	return arts, p.err()
}
