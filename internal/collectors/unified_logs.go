package collectors

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
	"github.com/plonxyz/triagectl/internal/syscmd"
)

const maxLogEntries = 5000 // per category

type UnifiedLogsCollector struct{}

func (c *UnifiedLogsCollector) ID() string          { return "unified_logs" }
func (c *UnifiedLogsCollector) Name() string        { return "Unified Logs" }
func (c *UnifiedLogsCollector) Description() string { return "Collects recent unified log entries" }
func (c *UnifiedLogsCollector) RequiresRoot() bool  { return false }

// logEntry represents a single entry from `log show --style ndjson`
type logEntry struct {
	Timestamp        string `json:"timestamp"`
	EventMessage     string `json:"eventMessage"`
	MessageType      string `json:"messageType"`
	ProcessImagePath string `json:"processImagePath"`
	SenderImagePath  string `json:"senderImagePath"`
	Subsystem        string `json:"subsystem"`
	Category         string `json:"category"`
	ProcessID        int    `json:"processID"`
}

func (e logEntry) time() time.Time {
	t, err := time.Parse("2006-01-02 15:04:05.999999-0700", e.Timestamp)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

func (c *UnifiedLogsCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	var arts []models.Artifact
	var p problems
	for _, cat := range []struct{ name, predicate string }{
		{"security", `eventMessage CONTAINS "authentication" OR eventMessage CONTAINS "login" OR eventMessage CONTAINS "sudo"`},
		{"network", `eventMessage CONTAINS "connection" OR eventMessage CONTAINS "network" OR process == "mDNSResponder"`},
		{"process", `eventMessage CONTAINS "exec" OR eventMessage CONTAINS "spawn" OR process == "kernel"`},
		{"errors", `messageType == error OR messageType == fault`},
	} {
		entries, seen, err := c.show(ctx, cat.predicate)
		p.add(logNote(cat.name, entries, seen, err))
		for _, e := range entries {
			data := map[string]interface{}{
				"category": cat.name, "event_message": e.EventMessage, "message_type": e.MessageType,
				"process": filepath.Base(e.ProcessImagePath), "process_path": e.ProcessImagePath,
				"subsystem": e.Subsystem, "pid": e.ProcessID, "timestamp": e.Timestamp,
			}
			a := artifact(c, "unified_log_"+cat.name, "", nil, data)
			if t := e.time(); !t.IsZero() {
				a.EventTime = &t
				data["timestamp"] = utc(t)
			}
			arts = append(arts, a)
		}
	}
	return arts, p.err()
}

// logNote says what is missing. The log comes with the oldest entries
// first, so an early stop costs the newest ones.
func logNote(category string, entries []logEntry, seen int, err error) error {
	switch {
	case err != nil && len(entries) > 0:
		missing := "later ones are missing"
		if n := seen - len(entries); n > 0 {
			missing += fmt.Sprintf(", and so are %d before %s", n, utc(entries[0].time()))
		}
		return fmt.Errorf("unified log, %s: stopped at the entry of %s, %s: %w",
			category, utc(entries[len(entries)-1].time()), missing, err)
	case err != nil:
		return fmt.Errorf("unified log, %s: %w", category, err)
	case seen > len(entries):
		return models.Notice(fmt.Sprintf("unified log, %s: %d entries in the last hour, only the newest %d were kept", category, seen, len(entries)))
	}
	return nil
}

func (c *UnifiedLogsCollector) show(ctx context.Context, predicate string) ([]logEntry, int, error) {
	cmd, err := syscmd.Command(ctx, "log", "show", "--style", "ndjson", "--last", "1h", "--predicate", predicate)
	if err != nil {
		return nil, 0, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, 0, err
	}
	if err := cmd.Start(); err != nil {
		return nil, 0, err
	}
	entries, seen, readErr := readLog(out, maxLogEntries)
	if readErr != nil {
		cmd.Process.Kill()
	}
	waitErr := cmd.Wait()
	switch {
	case ctx.Err() != nil:
		return entries, seen, ctx.Err()
	case readErr != nil:
		return entries, seen, readErr
	}
	return entries, seen, waitErr
}

// readLog reads one entry after the other, because an hour can be close
// to a gigabyte. It keeps the newest max entries and counts all.
func readLog(r io.Reader, max int) (kept []logEntry, seen int, err error) {
	dec := json.NewDecoder(bufio.NewReaderSize(r, 1<<20))
	for {
		var e logEntry
		if err = dec.Decode(&e); err != nil {
			if errors.Is(err, io.EOF) {
				err = nil
			}
			break
		}
		if e.Timestamp == "" {
			continue // the last line holds only the count
		}
		seen++
		if kept = append(kept, e); len(kept) >= 2*max {
			kept = append(kept[:0], kept[len(kept)-max:]...)
		}
	}
	if len(kept) > max {
		kept = kept[len(kept)-max:]
	}
	return kept, seen, err
}
