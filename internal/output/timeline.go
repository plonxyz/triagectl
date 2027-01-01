package output

import (
	"encoding/csv"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// WriteTimeline writes the artifacts in the CSV format of Timesketch.
// Its mandatory fields are message, datetime, timestamp and
// timestamp_desc.
func WriteTimeline(out io.Writer, artifacts []models.Artifact, summarize func(models.Artifact) string) error {
	type entry struct {
		when time.Time
		desc string
		art  models.Artifact
	}
	entries := make([]entry, 0, len(artifacts))
	for _, a := range artifacts {
		if a.EventTime != nil {
			entries = append(entries, entry{a.EventTime.UTC(), timestampDesc(a.ArtifactType), a})
		} else {
			// Timesketch needs a time. The description says that it is
			// not the time of the event.
			entries = append(entries, entry{a.Timestamp.UTC(), "Collection Time", a})
		}
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].when.Before(entries[j].when) })

	w := csv.NewWriter(out)
	w.Write([]string{"message", "datetime", "timestamp", "timestamp_desc", "collector_id", "artifact_type", "hostname", "risk_score", "data"})
	for _, e := range entries {
		msg := ""
		if summarize != nil {
			msg = summarize(e.art)
		}
		w.Write([]string{
			msg, e.when.Format("2006-01-02T15:04:05.000000-07:00"), strconv.FormatInt(e.when.UnixMicro(), 10), e.desc,
			e.art.CollectorID, e.art.ArtifactType, e.art.Hostname, strconv.Itoa(e.art.RiskScore), dataJSON(e.art.Data),
		})
	}
	w.Flush()
	return w.Error() // the first error of all writes
}

// timestampDesc says what the event time of an artifact type means.
func timestampDesc(typ string) string {
	switch typ {
	case "safari_history", "chrome_history":
		return "Browser Visit"
	case "user_launch_agent", "system_launch_agent", "system_launch_daemon":
		return "Persistence Modified"
	case "running_process":
		return "Process Started"
	case "bash_history", "zsh_history":
		return "Command Executed"
	case "quarantine_event":
		return "File Downloaded"
	case "app_usage":
		return "Application Used"
	case "tcc_permission":
		return "Permission Changed"
	case "user_crash_report", "system_crash_report":
		return "Crash Report"
	case "fs_event":
		return "File System Event"
	case "recent_file", "install_log", "system_application", "user_application", "library_extension",
		"xprotect_version", "ssh_private_key", "ssh_public_key", "ssh_config", "login_item_backgrounditems":
		return "File Modified"
	}
	if strings.HasPrefix(typ, "unified_log_") {
		return "Log Entry"
	}
	return "Event Logged"
}
