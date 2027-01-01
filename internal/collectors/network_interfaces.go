package collectors

import (
	"context"
	"net"
	"strings"

	"github.com/plonxyz/triagectl/internal/models"
)

type NetworkInterfacesCollector struct{}

func (c *NetworkInterfacesCollector) ID() string   { return "network_interfaces" }
func (c *NetworkInterfacesCollector) Name() string { return "Network Interfaces" }
func (c *NetworkInterfacesCollector) Description() string {
	return "Collects network interface details"
}
func (c *NetworkInterfacesCollector) RequiresRoot() bool { return false }

func (c *NetworkInterfacesCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var arts []models.Artifact
	var p problems
	for _, iface := range interfaces {
		addrs, err := iface.Addrs()
		p.add(err)
		var addresses []string
		for _, a := range addrs {
			addresses = append(addresses, a.String())
		}
		data := map[string]interface{}{
			"name": iface.Name, "mtu": iface.MTU, "mac": iface.HardwareAddr.String(),
			"flags": iface.Flags.String(), "addresses": addresses,
		}
		for _, line := range strings.Split(p.output(ctx, "ifconfig", iface.Name), "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(line), ":"); ok && (k == "status" || k == "media") {
				data[k] = strings.TrimSpace(v)
			}
		}
		arts = append(arts, artifact(c, "network_interface", "", nil, data))
	}

	for _, r := range parseRoutes(p.output(ctx, "netstat", "-nr")) {
		arts = append(arts, artifact(c, "routing_table_entry", "", nil, r))
	}

	const resolv = "/etc/resolv.conf"
	lines, _ := p.entryLines(ctx, newQuota(), resolv)
	for _, l := range lines {
		arts = append(arts, artifact(c, "dns_config", resolv, nil, map[string]interface{}{"entry": l.text, "source": resolv}))
	}
	if out := p.output(ctx, "scutil", "--dns"); out != "" {
		arts = append(arts, artifact(c, "dns_config_scutil", "", nil, map[string]interface{}{"output": out, "source": "scutil --dns"}))
	}
	return arts, p.err()
}

// parseRoutes reads netstat -nr: Destination Gateway Flags Netif Expire.
func parseRoutes(out string) []map[string]interface{} {
	var routes []map[string]interface{}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 4 || f[0] == "Destination" {
			continue
		}
		r := map[string]interface{}{
			"destination": f[0], "gateway": f[1], "flags": f[2], "interface": f[3], "raw_line": strings.TrimSpace(line),
		}
		if len(f) > 4 {
			r["expire"] = f[4]
		}
		routes = append(routes, r)
	}
	return routes
}
