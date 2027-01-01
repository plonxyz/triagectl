package collectors

import (
	"context"
	"path/filepath"

	"github.com/plonxyz/triagectl/internal/models"
)

type InstalledAppsCollector struct{}

func (c *InstalledAppsCollector) ID() string          { return "installed_apps" }
func (c *InstalledAppsCollector) Name() string        { return "Installed Applications" }
func (c *InstalledAppsCollector) Description() string { return "Collects installed applications" }
func (c *InstalledAppsCollector) RequiresRoot() bool  { return false }

func (c *InstalledAppsCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	var p problems
	arts := c.apps(&p, "/Applications", "system_application")
	home, err := userHome()
	if err != nil {
		p.add(err)
		return arts, p.err()
	}
	arts = append(arts, c.apps(&p, filepath.Join(home, "Applications"), "user_application")...)
	return arts, p.err()
}

func (c *InstalledAppsCollector) apps(p *problems, dir, typ string) []models.Artifact {
	list := p.folder(dir)
	var arts []models.Artifact
	for _, e := range list.entries {
		if e.IsDir() && filepath.Ext(e.Name()) == ".app" {
			arts = append(arts, list.artifact(c, typ, e, map[string]interface{}{"name": e.Name()}))
		}
	}
	return arts
}
