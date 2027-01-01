package collectors

import (
	"context"
	"database/sql"
	"path/filepath"

	"github.com/plonxyz/triagectl/internal/models"
)

type QuarantineEventsCollector struct{}

func (c *QuarantineEventsCollector) ID() string   { return "quarantine_events" }
func (c *QuarantineEventsCollector) Name() string { return "Quarantine Events" }
func (c *QuarantineEventsCollector) Description() string {
	return "Collects macOS quarantine events (downloaded files)"
}
func (c *QuarantineEventsCollector) RequiresRoot() bool { return false }

func (c *QuarantineEventsCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	home, err := userHome()
	if err != nil {
		return nil, err
	}
	path := filepath.Join(home, "Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2")
	var p problems
	arts, err := queryRows(ctx, newQuota(), database{path, []string{"LSQuarantineEvent"}, []string{`
		SELECT LSQuarantineEventIdentifier, CAST(LSQuarantineTimeStamp AS REAL), LSQuarantineAgentName,
			LSQuarantineAgentBundleIdentifier, LSQuarantineDataURLString, LSQuarantineOriginURLString
		FROM LSQuarantineEvent ORDER BY LSQuarantineTimeStamp DESC`},
		func(rows *sql.Rows) (models.Artifact, error) {
			// Every column can be NULL.
			var id, agent, bundle, dataURL, originURL sql.NullString
			var stamp sql.NullFloat64
			if err := rows.Scan(&id, &stamp, &agent, &bundle, &dataURL, &originURL); err != nil {
				return models.Artifact{}, err
			}
			data := map[string]interface{}{
				"event_id": id.String, "agent_name": agent.String, "agent_bundle": bundle.String,
				"data_url": dataURL.String, "origin_url": originURL.String,
			}
			a := artifact(c, "quarantine_event", path, nil, data)
			if stamp.Valid {
				t := macTime(stamp.Float64)
				a.EventTime = &t
				data["timestamp"] = utc(t)
			}
			return a, nil
		}})
	p.add(err)
	return arts, p.err()
}
