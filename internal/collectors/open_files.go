package collectors

import (
	"context"
	"strconv"
	"strings"

	"github.com/plonxyz/triagectl/internal/models"
)

type OpenFilesCollector struct{}

func (c *OpenFilesCollector) ID() string   { return "open_files" }
func (c *OpenFilesCollector) Name() string { return "Open Files (Network)" }
func (c *OpenFilesCollector) Description() string {
	return "Collects open network files and connections via lsof"
}
func (c *OpenFilesCollector) RequiresRoot() bool { return false }

func (c *OpenFilesCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	conns, err := listConnections(ctx)
	var arts []models.Artifact
	for _, n := range conns {
		data := map[string]interface{}{
			"command": n.Command, "pid": strconv.Itoa(int(n.PID)), "user": n.User,
			"fd": n.FD + n.Access, "type": n.Family, "device": n.Device, "node": n.Proto, "name": n.Name,
		}
		if n.State != "" {
			data["state"] = n.State
		}
		if local, remote, ok := strings.Cut(n.Name, "->"); ok {
			data["local_addr"], data["remote_addr"] = local, remote
		} else {
			data["listen_addr"] = n.Name
		}
		arts = append(arts, artifact(c, "open_network_file", "", nil, data))
	}
	return arts, err
}
