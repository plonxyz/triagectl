package collectors

import (
	"bufio"
	"context"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
	"github.com/plonxyz/triagectl/internal/syscmd"
)

type FSEventsCollector struct{}

func (c *FSEventsCollector) ID() string   { return "fsevents" }
func (c *FSEventsCollector) Name() string { return "FSEvents File System Changes" }
func (c *FSEventsCollector) Description() string {
	return "Collects recent file system events using fs_usage"
}
func (c *FSEventsCollector) RequiresRoot() bool { return true }

func (c *FSEventsCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	if os.Geteuid() != 0 {
		return nil, models.Notice("file system activity (fs_usage) is missing: it needs root, run triagectl with sudo")
	}
	// fs_usage never ends by itself.
	const duration, maxEvents = 5 * time.Second, 200
	toolCtx, cancel := context.WithTimeout(ctx, duration)
	defer cancel()
	cmd, err := syscmd.Command(toolCtx, "fs_usage", "-w", "-f", "filesys")
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	var arts []models.Artifact
	scanner := bufio.NewScanner(out)
	for len(arts) < maxEvents && scanner.Scan() {
		if data, event, ok := parseFSUsage(scanner.Text(), time.Now()); ok {
			arts = append(arts, artifact(c, "fs_event", "", &event, data))
		}
	}
	early := toolCtx.Err() == nil && len(arts) < maxEvents
	cancel()
	err = cmd.Wait()
	if !early {
		err = nil // stopped by us
	}
	return arts, err
}

var fsProcess = regexp.MustCompile(`^.*\s\d+\.\d{6}(?:\s+W)?\s+(.+)$`)

// parseFSUsage reads "15:04:05.123456 open F=5 ... /path 0.000012 W cat.1234".
// The time has no date, so it is taken from now. Both are in UTC.
func parseFSUsage(line string, now time.Time) (map[string]interface{}, time.Time, bool) {
	f := strings.Fields(line)
	if len(f) < 3 {
		return nil, time.Time{}, false
	}
	clock, err := time.Parse("15:04:05.999999", f[0])
	if err != nil {
		return nil, time.Time{}, false
	}
	now = now.UTC()
	event := time.Date(now.Year(), now.Month(), now.Day(), clock.Hour(), clock.Minute(), clock.Second(), clock.Nanosecond(), time.UTC)
	if event.Sub(now) > time.Hour {
		event = event.AddDate(0, 0, -1) // just before midnight
	}
	data := map[string]interface{}{"raw_event": strings.TrimSpace(line), "operation": f[1]}
	if m := fsProcess.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
		data["process"] = m[1] // can contain spaces
	}
	return data, event, true
}
