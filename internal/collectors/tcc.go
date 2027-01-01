package collectors

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"path/filepath"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

type TCCCollector struct{}

var systemTCC = "/Library/Application Support/com.apple.TCC/TCC.db" // tests replace it

func (c *TCCCollector) ID() string   { return "tcc_permissions" }
func (c *TCCCollector) Name() string { return "TCC Privacy Permissions" }
func (c *TCCCollector) Description() string {
	return "Collects Transparency, Consent, and Control database"
}
func (c *TCCCollector) RequiresRoot() bool { return false }

func (c *TCCCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	home, err := userHome()
	if err != nil {
		return nil, err
	}
	const db = "Library/Application Support/com.apple.TCC/TCC.db"
	moved := macOSMajor() >= 27
	kind := "user"
	if moved {
		kind = "user (before macOS 27)" // nobody writes to it any more
	}
	var p problems
	arts, err := c.collectTCCDatabase(ctx, filepath.Join(home, db), kind)
	if errors.Is(err, fs.ErrNotExist) && !moved {
		err = models.Notice("no TCC database of the user at ~/" + db)
	}
	p.add(err)
	system, err := c.collectTCCDatabase(ctx, systemTCC, "system")
	p.add(err)
	arts = append(arts, system...)
	if moved {
		user, err := c.fromTCCUtil(ctx, home, system)
		p.add(err)
		arts = append(arts, user...)
	}
	return arts, p.err()
}

func (c *TCCCollector) collectTCCDatabase(ctx context.Context, path, kind string) ([]models.Artifact, error) {
	// The columns differ between macOS versions.
	queries := []string{
		`SELECT service, client, client_type, auth_value, auth_reason, indirect_object_identifier, last_modified FROM access ORDER BY last_modified DESC`,
		`SELECT service, client, client_type, allowed, prompt_count, last_modified FROM access ORDER BY last_modified DESC`,
	}
	if kind == "system" {
		// Since macOS 27, permissions that an MDM server set can be in a
		// table of their own. In the database of a user, such a table
		// would be a trap.
		queries = append([]string{`SELECT service, client, client_type, auth_value, auth_reason, indirect_object_identifier, last_modified, NULL AS admin_auth_value FROM access
			UNION ALL SELECT service, client, client_type, auth_value, auth_reason, indirect_object_identifier, last_modified, admin_auth_value FROM managed_overrides
			ORDER BY last_modified DESC`}, queries...)
	}
	return queryRows(ctx, newQuota(), database{path, []string{"access"}, queries, func(rows *sql.Rows) (models.Artifact, error) {
		columns, err := rows.Columns()
		if err != nil {
			return models.Artifact{}, err
		}
		values, ptrs := make([]interface{}, len(columns)), make([]interface{}, len(columns))
		for i := range values {
			ptrs[i] = &values[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return models.Artifact{}, err
		}
		data := map[string]interface{}{"database_type": kind, "decision": "unknown"}
		var modified *time.Time
		for i, col := range columns {
			v := values[i]
			if b, ok := v.([]byte); ok {
				v = string(b)
			}
			n, isInt := v.(int64)
			switch {
			case col == "admin_auth_value" && !isInt:
				continue
			case col == "admin_auth_value":
				data["database_type"] = kind + " (managed)"
				data["admin_decision"] = tccDecision(n)
			case col == "last_modified" && isInt:
				t := time.Unix(n, 0).UTC()
				modified, v = &t, utc(t)
			case col == "auth_value" && isInt:
				data["decision"] = tccDecision(n)
			case col == "allowed" && isInt:
				data["decision"] = map[bool]string{true: "allowed", false: "denied"}[n != 0]
			}
			data[col] = v
		}
		return artifact(c, "tcc_permission", path, modified, data), nil
	}})
}

func tccDecision(authValue int64) string {
	switch authValue {
	case 0:
		return "denied"
	case 2:
		return "allowed"
	case 3:
		return "limited"
	case 5:
		return "allowed for this session"
	}
	return "unknown"
}
