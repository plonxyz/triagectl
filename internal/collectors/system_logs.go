package collectors

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

type SystemLogsCollector struct{}

func (c *SystemLogsCollector) ID() string          { return "system_logs" }
func (c *SystemLogsCollector) Name() string        { return "System Logs & Crash Reports" }
func (c *SystemLogsCollector) Description() string { return "Collects system logs and crash reports" }
func (c *SystemLogsCollector) RequiresRoot() bool  { return false }

func (c *SystemLogsCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	var arts []models.Artifact
	var p problems
	if home, err := userHome(); err != nil {
		p.add(err)
	} else {
		arts = c.recent(&p, filepath.Join(home, "Library/Logs/DiagnosticReports"), "user_crash_report")
	}
	arts = append(arts, c.recent(&p, "/Library/Logs/DiagnosticReports", "system_crash_report")...)
	const installLog = "/var/log/install.log"
	info, err := os.Lstat(installLog)
	p.add(err)
	if err == nil {
		arts = append(arts, fileArtifact(c, "install_log", installLog, info, map[string]interface{}{"size": info.Size()}))
	}
	return arts, p.err()
}

// recent returns the files of the last seven days.
func (c *SystemLogsCollector) recent(p *problems, dir, typ string) []models.Artifact {
	list := p.folder(dir)
	cutoff := time.Now().Add(-7 * 24 * time.Hour)
	var arts []models.Artifact
	for _, e := range list.entries {
		if !e.IsDir() && !e.ModTime().Before(cutoff) {
			arts = append(arts, list.artifact(c, typ, e, map[string]interface{}{"filename": e.Name(), "size": e.Size()}))
		}
	}
	return arts
}
