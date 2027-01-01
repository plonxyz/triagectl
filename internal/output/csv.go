package output

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

// formatTime is the format of all time columns: UTC with milliseconds,
// so that sorting the text sorts by time.
func formatTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// dataJSON never fails: an artifact that cannot be converted is stored
// as text instead of being lost.
func dataJSON(data map[string]interface{}) string {
	b, err := json.Marshal(data)
	if err != nil {
		b, _ = json.Marshal(map[string]string{"raw": fmt.Sprintf("%+v", data), "json_error": err.Error()})
	}
	return string(b)
}

// WriteCSV writes all artifacts as CSV.
func WriteCSV(out io.Writer, artifacts []models.Artifact) error {
	w := csv.NewWriter(out)
	w.Write([]string{"timestamp", "collector_id", "artifact_type", "hostname", "risk_score", "event_time", "data_json"})
	for _, a := range artifacts {
		risk, event := "", ""
		if a.RiskScore > 0 {
			risk = strconv.Itoa(a.RiskScore)
		}
		if a.EventTime != nil {
			event = formatTime(*a.EventTime)
		}
		w.Write([]string{formatTime(a.Timestamp), a.CollectorID, a.ArtifactType, a.Hostname, risk, event, dataJSON(a.Data)})
	}
	w.Flush()
	return w.Error() // the first error of all writes
}
