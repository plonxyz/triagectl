package collectors

import (
	"context"
	"syscall"

	"github.com/plonxyz/triagectl/internal/models"
)

type NetworkConnectionsCollector struct{}

func (c *NetworkConnectionsCollector) ID() string   { return "network_connections" }
func (c *NetworkConnectionsCollector) Name() string { return "Network Connections" }
func (c *NetworkConnectionsCollector) Description() string {
	return "Collects active network connections"
}
func (c *NetworkConnectionsCollector) RequiresRoot() bool { return false }

func (c *NetworkConnectionsCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	conns, err := listConnections(ctx)
	var arts []models.Artifact
	for _, n := range conns {
		arts = append(arts, artifact(c, "network_connection", "", nil, connectionData(n)))
	}
	return arts, err
}

func connectionData(n connection) map[string]interface{} {
	data := map[string]interface{}{
		"fd": n.FD, "family": syscall.AF_INET, "protocol": n.Proto,
		"local_addr": n.LocalAddr, "local_port": n.LocalPort,
		"remote_addr": n.RemoteAddr, "remote_port": n.RemotePort,
		"status": n.State, "pid": n.PID, "process": n.Command,
	}
	if n.Family == "IPv6" {
		data["family"] = syscall.AF_INET6
	}
	switch n.Proto {
	case "TCP":
		data["type"] = syscall.SOCK_STREAM
	case "UDP":
		data["type"] = syscall.SOCK_DGRAM
	}
	return data
}
