package collectors

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/plonxyz/triagectl/internal/evidence"
	"github.com/plonxyz/triagectl/internal/models"
	"github.com/plonxyz/triagectl/internal/syscmd"
)

type ScheduledTasksCollector struct{}

func (c *ScheduledTasksCollector) ID() string   { return "scheduled_tasks" }
func (c *ScheduledTasksCollector) Name() string { return "Scheduled Tasks (Cron)" }
func (c *ScheduledTasksCollector) Description() string {
	return "Collects cron jobs and scheduled tasks"
}
func (c *ScheduledTasksCollector) RequiresRoot() bool { return false }

func (c *ScheduledTasksCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	var arts []models.Artifact
	var p problems

	r, err := syscmd.Run(ctx, "crontab", "-l")
	if err != nil && !strings.Contains(err.Error(), "no crontab for") {
		p.add(err)
	}
	q := newQuota()
	own, missing := entryLines(ctx, q.source(), r.Stdout)
	if missing > 0 {
		p.add(fmt.Errorf("crontab has too many entries; the last %d are missing", missing))
	}
	for _, l := range own {
		arts = append(arts, artifact(c, "user_crontab", "", nil, map[string]interface{}{
			"line_number": l.number, "entry": l.text, "user": os.Getenv("USER"),
		}))
	}

	paths := []string{"/etc/crontab", "/etc/cron.d", "/etc/periodic/daily", "/etc/periodic/weekly", "/etc/periodic/monthly"}
	if home, err := userHome(); err != nil {
		p.add(err)
	} else {
		paths = append(paths, filepath.Join(home, ".periodic"))
	}
	for _, path := range paths {
		arts = append(arts, c.cronFiles(ctx, &p, q, path)...)
	}

	for _, l := range strings.Split(p.output(ctx, "atq"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			arts = append(arts, artifact(c, "at_job", "", nil, map[string]interface{}{"entry": l}))
		}
	}
	return arts, p.err()
}

// cronFiles returns the entries of a file or of all files in a directory.
func (c *ScheduledTasksCollector) cronFiles(ctx context.Context, p *problems, q *quota, path string) []models.Artifact {
	files := []string{path}
	d, err := evidence.OpenDir(path)
	switch {
	case err == nil:
		d.Close()
		files = nil
		for _, e := range p.folder(path).entries {
			if !e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
				files = append(files, filepath.Join(path, e.Name()))
			}
		}
	case !errors.Is(err, syscall.ENOTDIR): // ENOTDIR: a file
		p.add(err)
		return nil
	}
	var arts []models.Artifact
	for _, file := range files {
		lines, link := p.entryLines(ctx, q, file)
		for _, l := range lines {
			data := map[string]interface{}{"file": filepath.Base(file), "path": file, "line_number": l.number, "entry": l.text}
			if link != "" {
				data["symlink_target"] = link
			}
			arts = append(arts, artifact(c, "system_cron", file, nil, data))
		}
	}
	return arts
}
