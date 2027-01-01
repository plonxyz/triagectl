package collectors

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/plonxyz/triagectl/internal/evidence"
	"github.com/plonxyz/triagectl/internal/models"
)

type SSHCollector struct{}

func (c *SSHCollector) ID() string   { return "ssh_config" }
func (c *SSHCollector) Name() string { return "SSH Keys & Configuration" }
func (c *SSHCollector) Description() string {
	return "Collects SSH keys, configs, and known hosts"
}
func (c *SSHCollector) RequiresRoot() bool { return false }

func (c *SSHCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	home, err := userHome()
	if err != nil {
		return nil, err
	}
	dir := filepath.Join(home, ".ssh")
	var arts []models.Artifact
	var p problems
	q := newQuota()

	for _, name := range []string{"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"} {
		// Of a private key only the metadata is collected.
		path := filepath.Join(dir, name)
		info, err := os.Lstat(path)
		p.add(err)
		if err == nil {
			data := map[string]interface{}{"key_type": name, "size": info.Size(), "mode": info.Mode().String()}
			if info.Mode()&fs.ModeSymlink != 0 {
				if key, err := os.Stat(path); err != nil {
					p.add(fmt.Errorf("the target of the link %s: %v", path, err))
				} else {
					data["target_size"], data["target_mode"] = key.Size(), key.Mode().String()
					data["target_mod_time"] = utc(key.ModTime())
				}
			}
			arts = append(arts, fileArtifact(c, "ssh_private_key", path, info, data))
		}
		if f := c.read(&p, path+".pub"); f != nil {
			a := c.content("ssh_public_key", path+".pub", f)
			a.Data["key_type"] = name
			arts = append(arts, a)
		}
	}

	config := filepath.Join(dir, "config")
	if f := c.read(&p, config); f != nil {
		arts = append(arts, c.content("ssh_config", config, f))
	}
	for _, list := range []struct{ file, typ, key string }{
		{"known_hosts", "ssh_known_host", "entry"},
		{"authorized_keys", "ssh_authorized_key", "key"},
	} {
		path := filepath.Join(dir, list.file)
		lines, target := p.entryLines(ctx, q, path)
		for _, l := range lines {
			data := map[string]interface{}{"line_number": l.number, list.key: l.text}
			if target != "" {
				data["symlink_target"] = target
			}
			arts = append(arts, artifact(c, list.typ, path, nil, data))
		}
	}
	return arts, p.err()
}

func (c *SSHCollector) read(p *problems, path string) *evidence.File {
	f, err := evidence.ReadFile(path, maxContent)
	p.add(err)
	if err == nil && f.Truncated {
		p.add(fmt.Errorf("%s has %d bytes; only the first %d were read", path, f.Size, maxContent))
	}
	return f
}

func (c *SSHCollector) content(typ, path string, f *evidence.File) models.Artifact {
	mod := f.ModTime.UTC()
	data := map[string]interface{}{
		"path": path, "mod_time": utc(mod), "size": f.Size, "content": string(f.Data),
	}
	if f.LinkTarget != "" {
		data["symlink_target"] = f.LinkTarget
	}
	if f.Truncated {
		data["truncated"] = true
	}
	return artifact(c, typ, path, &mod, data)
}

type textLine struct {
	number int
	text   string
}

// entryLines returns the lines of a file that are neither empty nor a
// comment, and the real path if a link leads to the file.
func (p *problems) entryLines(ctx context.Context, q *quota, path string) ([]textLine, string) {
	f, err := evidence.ReadFile(path, maxTextFile)
	if err != nil {
		p.add(err)
		return nil, ""
	}
	if f.Truncated {
		p.add(fmt.Errorf("%s has %d bytes; only the first %d were read", path, f.Size, maxTextFile))
	}
	mine := q.source()
	lines, missing := entryLines(ctx, mine, f.Data)
	for _, l := range lines {
		q.take(int64(len(l.text)))
	}
	if missing > 0 {
		p.add(fmt.Errorf("%s has too many entries; the last %d are missing", path, missing))
	}
	p.add(ctx.Err())
	return lines, f.LinkTarget
}

func entryLines(ctx context.Context, q *quota, content []byte) (out []textLine, missing int) {
	n := 0
	for l := range strings.SplitSeq(string(content), "\n") {
		if n++; n%10000 == 0 && ctx.Err() != nil {
			break
		}
		if l = strings.TrimSpace(l); l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if missing > 0 || !q.take(int64(len(l))) {
			missing++
			continue
		}
		out = append(out, textLine{n, l})
	}
	return out, missing
}
