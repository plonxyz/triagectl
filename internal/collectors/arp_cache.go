package collectors

import (
	"context"
	"regexp"
	"strings"

	"github.com/plonxyz/triagectl/internal/models"
)

type ARPCacheCollector struct{}

func (c *ARPCacheCollector) ID() string   { return "arp_cache" }
func (c *ARPCacheCollector) Name() string { return "ARP Cache" }
func (c *ARPCacheCollector) Description() string {
	return "Collects ARP cache entries for network mapping"
}
func (c *ARPCacheCollector) RequiresRoot() bool { return false }

func (c *ARPCacheCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	var p problems
	// -n: a name lookup would show up in the network and take long.
	entries := parseARP(p.output(ctx, "arp", "-an"))
	if len(entries) == 0 && len(p.errs) == 0 {
		p.add(models.Notice("the ARP table is empty; macOS 15 and later hide it from programs without the Local Network permission"))
	}
	var arts []models.Artifact
	for _, e := range entries {
		arts = append(arts, artifact(c, "arp_entry", "", nil, e))
	}
	return arts, p.err()
}

// name (IP) at MAC on interface [flags]
var arpLine = regexp.MustCompile(`^(\S+)\s+\(([^)]+)\)\s+at\s+(\S+)\s+on\s+(\S+)\s*(.*)$`)

func parseARP(out string) []map[string]interface{} {
	var entries []map[string]interface{}
	for _, line := range strings.Split(out, "\n") {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		data := map[string]interface{}{"raw_line": line}
		if m := arpLine.FindStringSubmatch(line); m != nil {
			data["ip"], data["mac"], data["interface"] = m[2], m[3], m[4]
			if m[1] != "?" {
				data["hostname"] = m[1]
			}
			if m[5] != "" {
				data["flags"] = m[5]
			}
		}
		entries = append(entries, data)
	}
	return entries
}
