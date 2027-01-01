package collectors

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/plonxyz/triagectl/internal/evidence"
	"github.com/plonxyz/triagectl/internal/models"
	"github.com/plonxyz/triagectl/internal/syscmd"
)

const (
	maxTextFile = 64 << 20 // files that are read line by line
	maxContent  = 4 << 20  // files that end up in the output as a whole
)

// What one source may contribute. A small hostile file can otherwise
// produce millions of artifacts and use up the memory of the Mac.
var maxRows = 200_000

const maxText = 64 << 20

var hostname = sync.OnceValue(func() string {
	h, _ := os.Hostname()
	return h
})

func userHome() (string, error) { return evidence.UserHome() }

// utc formats a time for the output. All times in the output are UTC.
func utc(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// macTime converts seconds since 2001-01-01 UTC.
func macTime(sec float64) time.Time {
	whole := int64(sec)
	return time.Unix(978307200+whole, int64((sec-float64(whole))*1e6)*1000).UTC()
}

func artifact(c Collector, typ, source string, event *time.Time, data map[string]interface{}) models.Artifact {
	now := time.Now().UTC()
	return models.Artifact{
		Timestamp:    now,
		CollectorID:  c.ID(),
		ArtifactType: typ,
		Hostname:     hostname(),
		EventTime:    event,
		Data:         data,
		Metadata: models.ArtifactMetadata{
			Success:      true,
			RequiresRoot: c.RequiresRoot(),
			SourcePath:   source,
			CollectedAt:  now.Format(time.RFC3339),
		},
	}
}

// fileArtifact describes a file by its metadata. The event time is the
// time of the last change.
func fileArtifact(c Collector, typ, path string, info fs.FileInfo, data map[string]interface{}) models.Artifact {
	mod := info.ModTime().UTC()
	data["path"] = path
	data["mod_time"] = utc(mod)
	if info.Mode()&fs.ModeSymlink != 0 {
		if target, err := os.Readlink(path); err == nil {
			data["symlink_target"] = target
		}
	}
	return artifact(c, typ, path, &mod, data)
}

// problems gathers what went wrong while a collector keeps going.
type problems struct{ errs []error }

// add keeps err unless it is nil or only says that the evidence does
// not exist, which is an ordinary answer.
func (p *problems) add(err error) {
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		p.errs = append(p.errs, evidence.Explain(err))
	}
}

func (p *problems) err() error { return errors.Join(p.errs...) }

// output runs a system tool and returns what it printed. Output that
// comes with an error is returned as well.
func (p *problems) output(ctx context.Context, name string, args ...string) string {
	r, err := syscmd.Run(ctx, name, args...)
	p.add(err)
	return string(r.Stdout)
}

// notUnderstood reports lines of a tool that a parser could not read,
// for example because a new macOS prints them differently.
func (p *problems) notUnderstood(tool string, lines int) {
	if lines > 0 {
		p.add(fmt.Errorf("%s: %d lines were not understood", tool, lines))
	}
}

// quota is what a collector, or one of its sources, may still add.
type quota struct {
	rows int
	text int64
}

// newQuota is for a whole collector, which can have many sources.
func newQuota() *quota { return &quota{3 * maxRows, 3 * maxText} }

// source returns the quota of a single source.
func (q *quota) source() *quota { return &quota{min(q.rows, maxRows), min(q.text, maxText)} }

// take reports whether another row with n bytes of text fits.
func (q *quota) take(n int64) bool {
	if q.rows < 1 || q.text < n {
		return false
	}
	q.rows--
	q.text -= n
	return true
}

// folder is the content of a directory.
type folder struct {
	path, target string // target is set if a link leads somewhere else
	entries      []fs.FileInfo
}

func (p *problems) folder(path string) folder {
	d, err := evidence.OpenDir(path)
	if err != nil {
		p.add(err)
		return folder{path: path}
	}
	defer d.Close()
	entries, more, err := d.Entries(maxRows)
	p.add(err)
	if more {
		p.add(fmt.Errorf("%s has more than %d entries; the others are missing", path, maxRows))
	}
	return folder{path, d.LinkTarget, entries}
}

// artifact describes an entry of the directory.
func (f folder) artifact(c Collector, typ string, info fs.FileInfo, data map[string]interface{}) models.Artifact {
	if f.target != "" {
		data["directory_link_target"] = f.target
	}
	return fileArtifact(c, typ, filepath.Join(f.path, info.Name()), info, data)
}

// untilTimeout yields the matching names in a folder. When the time is
// up, it stops and reports which ones are left.
func (p *problems) untilTimeout(ctx context.Context, f folder, match func(name string) bool) iter.Seq2[int, string] {
	return func(yield func(int, string) bool) {
		var left []string
		for i, e := range f.entries {
			switch name := e.Name(); {
			case !match(name):
			case ctx.Err() != nil:
				left = append(left, name)
			case !yield(i, name):
				return
			}
		}
		if n := len(left); n > 0 {
			p.add(fmt.Errorf("%s: no time for %d more: %s: %w", f.path, n, strings.Join(left, ", "), ctx.Err()))
		}
	}
}
