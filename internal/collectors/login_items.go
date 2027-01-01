package collectors

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/plonxyz/triagectl/internal/evidence"
	"github.com/plonxyz/triagectl/internal/models"
	"github.com/plonxyz/triagectl/internal/syscmd"
)

type LoginItemsCollector struct{}

func (c *LoginItemsCollector) ID() string   { return "login_items" }
func (c *LoginItemsCollector) Name() string { return "Login Items" }
func (c *LoginItemsCollector) Description() string {
	return "Collects login items and background task management entries"
}
func (c *LoginItemsCollector) RequiresRoot() bool { return false }

func (c *LoginItemsCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	var arts []models.Artifact
	var p problems
	if os.Geteuid() != 0 {
		// sfltool would open a password dialog on the screen.
		p.add(models.Notice("background items (sfltool dumpbtm) are missing: they need root, run triagectl with sudo"))
	} else {
		for _, item := range parseBTM(p.output(ctx, "sfltool", "dumpbtm")) {
			arts = append(arts, artifact(c, "login_item_btm", "", nil, item))
		}
	}

	home, err := userHome()
	if err != nil {
		p.add(err)
		return arts, p.err()
	}
	path := filepath.Join(home, "Library/Application Support/com.apple.backgroundtaskmanagementagent/backgrounditems.btm")
	f, err := evidence.ReadFile(path, maxContent)
	if err != nil {
		p.add(err)
		return arts, p.err()
	}
	r, err := syscmd.RunInput(ctx, f.Data, "plutil", "-convert", "xml1", "-o", "-", "--", "-")
	p.add(err)
	if len(r.Stdout) > 4*maxContent { // a small plist can unfold into a huge one
		r.Stdout = r.Stdout[:4*maxContent]
		p.add(fmt.Errorf("%s is too large; only the start was kept", path))
	}
	if err == nil {
		mod := f.ModTime.UTC()
		arts = append(arts, artifact(c, "login_item_backgrounditems", path, &mod, map[string]interface{}{
			"path": path, "content": string(r.Stdout), "mod_time": utc(mod),
		}))
	}
	return arts, p.err()
}

// parseBTM reads blocks of "key: value" lines that are separated by
// empty lines.
func parseBTM(out string) []map[string]interface{} {
	var items []map[string]interface{}
	item := map[string]interface{}{}
	for _, line := range append(strings.Split(out, "\n"), "") {
		line = strings.TrimSpace(line)
		if line == "" {
			if len(item) > 0 {
				items = append(items, item)
				item = map[string]interface{}{}
			}
			continue
		}
		if key, value, ok := strings.Cut(line, ":"); ok {
			item[strings.TrimSpace(key)] = strings.TrimSpace(value)
		}
	}
	return items
}
