package collectors

import (
	"context"
	"fmt"
	"strings"

	"github.com/plonxyz/triagectl/internal/evidence"
	"github.com/plonxyz/triagectl/internal/models"
	"github.com/plonxyz/triagectl/internal/syscmd"
)

type GatekeeperCollector struct{}

func (c *GatekeeperCollector) ID() string   { return "gatekeeper" }
func (c *GatekeeperCollector) Name() string { return "Gatekeeper/XProtect/SIP" }
func (c *GatekeeperCollector) Description() string {
	return "Collects Gatekeeper, XProtect, and SIP security status"
}
func (c *GatekeeperCollector) RequiresRoot() bool { return false }

func (c *GatekeeperCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	var arts []models.Artifact
	var p problems

	status, err := gatekeeperStatus(syscmd.Run(ctx, "spctl", "--status"))
	p.add(err)
	if err == nil {
		arts = append(arts, artifact(c, "gatekeeper_status", "", nil, status))
	}

	if status := strings.TrimSpace(p.output(ctx, "csrutil", "status")); status != "" {
		state := sipState(status)
		arts = append(arts, artifact(c, "sip_status", "", nil, map[string]interface{}{
			"raw_status": status, "state": state, "enabled": state == "enabled",
		}))
	}

	if a := c.xprotect(ctx, &p); a != nil {
		arts = append(arts, *a)
	}
	return arts, p.err()
}

// gatekeeperStatus reads the answer of spctl, which exits with 1 when
// Gatekeeper is off. That is an answer, and the most important one.
func gatekeeperStatus(r syscmd.Result, err error) (map[string]interface{}, error) {
	status := strings.TrimSpace(string(r.Stdout) + r.Stderr)
	on, off := strings.Contains(status, "assessments enabled"), strings.Contains(status, "assessments disabled")
	switch {
	case on || off:
		return map[string]interface{}{"raw_status": status, "enabled": on}, nil
	case err != nil:
		return nil, err
	}
	return nil, fmt.Errorf("spctl: unknown answer %q", status)
}

// sipState returns enabled, disabled, custom (parts are switched off)
// or unknown.
func sipState(status string) string {
	_, rest, ok := strings.Cut(status, "status:")
	line, _, _ := strings.Cut(rest, "\n")
	line = strings.TrimSpace(line)
	switch {
	case !ok:
		return "unknown"
	case strings.Contains(line, "Custom Configuration"):
		return "custom"
	case strings.HasPrefix(line, "enabled"):
		return "enabled"
	case strings.HasPrefix(line, "disabled"):
		return "disabled"
	}
	return "unknown"
}

func (c *GatekeeperCollector) xprotect(ctx context.Context, p *problems) *models.Artifact {
	// The first one is in use since macOS 15, the others can be old
	// copies.
	for _, bundle := range []string{
		"/private/var/protected/xprotect/XProtect.bundle",
		"/Library/Apple/System/Library/CoreServices/XProtect.bundle",
		"/System/Library/CoreServices/XProtect.bundle",
	} {
		path := bundle + "/Contents/Info.plist"
		f, err := evidence.ReadFile(path, maxContent)
		if err != nil {
			p.add(err)
			continue
		}
		r, err := syscmd.RunInput(ctx, f.Data, "plutil", "-convert", "xml1", "-o", "-", "--", "-")
		if err != nil {
			p.add(err)
			continue
		}
		mod := f.ModTime.UTC()
		a := artifact(c, "xprotect_version", path, &mod, map[string]interface{}{
			"plist_path": path, "version": extractPlistValue(string(r.Stdout), "CFBundleShortVersionString"),
			"raw_plist": string(r.Stdout), "mod_time": utc(mod),
		})
		return &a
	}
	return nil
}

func extractPlistValue(content, key string) string {
	_, rest, ok := strings.Cut(content, "<key>"+key+"</key>")
	if !ok {
		return ""
	}
	_, rest, ok = strings.Cut(rest, "<string>")
	value, _, closed := strings.Cut(rest, "</string>")
	if !ok || !closed {
		return ""
	}
	return value
}
