package collectors

import (
	"context"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"

	"github.com/plonxyz/triagectl/internal/evidence"
	"github.com/plonxyz/triagectl/internal/models"
)

const maxRecentFiles = 500 // per directory

type RecentFilesCollector struct{}

func (c *RecentFilesCollector) ID() string   { return "recent_files" }
func (c *RecentFilesCollector) Name() string { return "Recent Files" }
func (c *RecentFilesCollector) Description() string {
	return "Collects recently modified files from user directories"
}
func (c *RecentFilesCollector) RequiresRoot() bool { return false }

func (c *RecentFilesCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	home, err := userHome()
	if err != nil {
		return nil, err
	}
	var arts []models.Artifact
	var p problems
	for _, dir := range []struct{ name, kind string }{
		{"Downloads", "download"}, {"Desktop", "desktop"}, {"Documents", "document"},
	} {
		// A link at this place is unusual, and a walk would stop at it.
		path := filepath.Join(home, dir.name)
		top, err := evidence.OpenDir(path)
		if err != nil {
			p.add(err)
			continue
		}
		root, err := top.Root()
		top.Close()
		if err != nil {
			p.add(err)
			continue
		}
		files, seen, err := newestFiles(ctx, root.FS(), maxRecentFiles)
		root.Close()
		if err != nil {
			p.add(fmt.Errorf("%s: %w", path, err))
		} else if seen > len(files) {
			p.add(models.Notice(fmt.Sprintf("%s: %d files, only the %d newest were kept", path, seen, len(files))))
		}
		for _, f := range files {
			data := map[string]interface{}{"name": f.info.Name(), "size": f.info.Size(), "file_type": dir.kind}
			if top.LinkTarget != "" {
				data["directory_link_target"] = top.LinkTarget
			}
			arts = append(arts, fileArtifact(c, "recent_file", filepath.Join(path, f.path), f.info, data))
		}
	}
	return arts, p.err()
}

type fileEntry struct {
	path string
	info fs.FileInfo
}

// newestFiles looks at every file and returns the newest ones and the
// number of all. If it has to stop early, it returns what it has
// together with an error.
func newestFiles(ctx context.Context, dir fs.FS, limit int) (files []fileEntry, seen int, err error) {
	keepNewest := func() {
		sort.Slice(files, func(i, j int) bool { return files[i].info.ModTime().After(files[j].info.ModTime()) })
		if len(files) > limit {
			files = files[:limit]
		}
	}
	var firstErr error
	unreadable := 0
	err = fs.WalkDir(dir, ".", func(path string, d fs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			if path == "." {
				return err
			}
			if unreadable++; firstErr == nil {
				firstErr = err
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil // deleted in the meantime
		}
		seen++
		if files = append(files, fileEntry{path, info}); len(files) >= 20*limit {
			keepNewest()
		}
		return nil
	})
	keepNewest()
	switch {
	case ctx.Err() != nil:
		err = fmt.Errorf("stopped after %d files, newer ones may be missing: %w", seen, ctx.Err())
	case err == nil && unreadable > 0:
		err = fmt.Errorf("%d folders could not be read, the first: %w", unreadable, firstErr)
	}
	return files, seen, err
}
