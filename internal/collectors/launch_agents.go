package collectors

import (
	"context"
	"path/filepath"

	"github.com/plonxyz/triagectl/internal/models"
)

type LaunchAgentsCollector struct{}

func (c *LaunchAgentsCollector) ID() string   { return "launch_agents" }
func (c *LaunchAgentsCollector) Name() string { return "Launch Agents/Daemons" }
func (c *LaunchAgentsCollector) Description() string {
	return "Collects persistence mechanisms via Launch Agents and Daemons"
}
func (c *LaunchAgentsCollector) RequiresRoot() bool { return false }

func (c *LaunchAgentsCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	type location struct{ path, typ string }
	locations := []location{
		{"/Library/LaunchAgents", "system_launch_agent"},
		{"/Library/LaunchDaemons", "system_launch_daemon"},
		{"/System/Library/LaunchAgents", "system_launch_agent"},
		{"/System/Library/LaunchDaemons", "system_launch_daemon"},
	}
	var arts []models.Artifact
	var p problems
	if home, err := userHome(); err != nil {
		p.add(err)
	} else {
		locations = append(locations, location{filepath.Join(home, "Library/LaunchAgents"), "user_launch_agent"})
	}
	for _, loc := range locations {
		dir := p.folder(loc.path)
		for _, e := range dir.entries {
			if !e.IsDir() {
				arts = append(arts, dir.artifact(c, loc.typ, e, map[string]interface{}{
					"name": e.Name(), "size": e.Size(), "directory": loc.path,
				}))
			}
		}
	}
	return arts, p.err()
}
