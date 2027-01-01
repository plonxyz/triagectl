package collectors

import (
	"context"
	"regexp"
	"strings"

	"github.com/plonxyz/triagectl/internal/models"
)

type FirewallCollector struct{}

func (c *FirewallCollector) ID() string   { return "firewall" }
func (c *FirewallCollector) Name() string { return "Firewall Status" }
func (c *FirewallCollector) Description() string {
	return "Collects macOS Application Firewall configuration"
}
func (c *FirewallCollector) RequiresRoot() bool { return false }

func (c *FirewallCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	const tool = "/usr/libexec/ApplicationFirewall/socketfilterfw"
	var p problems
	data := firewallData(p.output(ctx, tool, "--getglobalstate"), p.output(ctx, tool, "--getstealthmode"), p.output(ctx, tool, "--getblockall"))
	allowed, blocked := firewallApps(p.output(ctx, tool, "--listapps"))
	data["allowed_apps"], data["allowed_app_count"] = allowed, len(allowed)
	data["blocked_apps"], data["blocked_app_count"] = blocked, len(blocked)
	if data["global_state"] == "" {
		return nil, p.err()
	}
	return []models.Artifact{artifact(c, "firewall_status", "", nil, data)}, p.err()
}

// firewallData turns the answers into yes or no. An answer that is not
// known leaves the value out instead of guessing.
func firewallData(global, stealth, block string) map[string]interface{} {
	global, stealth, block = strings.TrimSpace(global), strings.TrimSpace(stealth), strings.TrimSpace(block)
	data := map[string]interface{}{"global_state": global, "stealth_mode": stealth, "block_all": block}
	blockAll := strings.Contains(global, "State = 2") // blocks everything that is not essential
	switch {
	case blockAll, strings.Contains(global, "State = 1"):
		data["enabled"] = true
	case strings.Contains(global, "State = 0"):
		data["enabled"] = false
	}
	if on, ok := onOff(stealth); ok {
		data["stealth_enabled"] = on
	}
	if on, ok := onOff(block); ok || blockAll {
		data["block_all_enabled"] = on || blockAll
	}
	return data
}

var onOffWord = regexp.MustCompile(`(?i)\b(on|enabled|off|disabled)\b[.!]?$`)

func onOff(s string) (on, ok bool) {
	m := onOffWord.FindStringSubmatch(s)
	if m == nil {
		return false, false
	}
	w := strings.ToLower(m[1])
	return w == "on" || w == "enabled", true
}

var firewallApp = regexp.MustCompile(`^\d+\s*:\s*(.+)$`)

func firewallApps(out string) (allowed, blocked []string) {
	app := ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch m := firewallApp.FindStringSubmatch(line); {
		case m != nil:
			app = m[1]
		case app != "" && strings.Contains(line, "Allow incoming"):
			allowed, app = append(allowed, app), ""
		case app != "" && strings.Contains(line, "Block incoming"):
			blocked, app = append(blocked, app), ""
		}
	}
	return allowed, blocked
}
