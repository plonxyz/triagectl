package collectors

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/plonxyz/triagectl/internal/models"
)

type ExtensionsCollector struct{}

func (c *ExtensionsCollector) ID() string   { return "extensions" }
func (c *ExtensionsCollector) Name() string { return "System/Kernel Extensions" }
func (c *ExtensionsCollector) Description() string {
	return "Collects system extensions, kernel extensions, and third-party extensions"
}
func (c *ExtensionsCollector) RequiresRoot() bool { return false }

func (c *ExtensionsCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	var arts []models.Artifact
	var p problems
	list, bad := systemExtensions(p.output(ctx, "systemextensionsctl", "list"))
	p.notUnderstood("systemextensionsctl", bad)
	for _, d := range list {
		arts = append(arts, artifact(c, "system_extension", "", nil, d))
	}
	list, bad = kernelExtensions(p.output(ctx, "kextstat", "-l"))
	p.notUnderstood("kextstat", bad)
	for _, d := range list {
		arts = append(arts, artifact(c, "kernel_extension", "", nil, d))
	}
	const dir = "/Library/Extensions"
	entries, err := os.ReadDir(dir)
	p.add(err)
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			p.add(err)
			continue
		}
		arts = append(arts, fileArtifact(c, "library_extension", filepath.Join(dir, e.Name()), info, map[string]interface{}{
			"name": e.Name(), "is_dir": e.IsDir(), "size": info.Size(),
		}))
	}
	return arts, p.err()
}

var nameVersion = regexp.MustCompile(`^(\S+) \((.*)\)$`)

// systemExtensions reads the table of systemextensionsctl:
// enabled, active, team, bundle (version), name, [state]. Lines without
// a tab are headings. A line that looks different is kept as it is.
func systemExtensions(out string) (list []map[string]interface{}, bad int) {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(line, "\t")
		if len(f) < 2 || f[0] == "enabled" {
			continue
		}
		if len(f) != 6 {
			bad++
			list = append(list, map[string]interface{}{"raw_line": line})
			continue
		}
		data := map[string]interface{}{
			"raw_line": line, "enabled": strings.TrimSpace(f[0]) == "*", "active": strings.TrimSpace(f[1]) == "*",
			"team_id": f[2], "identifier": f[3], "name": f[4], "state": strings.Trim(strings.TrimSpace(f[5]), "[]"),
		}
		if m := nameVersion.FindStringSubmatch(f[3]); m != nil {
			data["identifier"], data["version"] = m[1], m[2]
		}
		list = append(list, data)
	}
	return list, bad
}

// Index Refs Address Size Wired Name (Version) UUID <Linked Against>
var kextLine = regexp.MustCompile(`^\s*(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+) \(([^)]*)\)`)

func kernelExtensions(out string) (list []map[string]interface{}, bad int) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		m := kextLine.FindStringSubmatch(line)
		switch {
		case m != nil:
			list = append(list, map[string]interface{}{
				"raw_line": line, "index": m[1], "refs": m[2], "address": m[3],
				"size": m[4], "wired": m[5], "name": m[6], "version": m[7],
			})
		case line != "" && line[0] >= '0' && line[0] <= '9': // not a heading
			bad++
			list = append(list, map[string]interface{}{"raw_line": line})
		}
	}
	return list, bad
}
