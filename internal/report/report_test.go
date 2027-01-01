package report

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/plonxyz/triagectl/internal/models"
)

func art(typ string, score int, data map[string]interface{}) models.Artifact {
	return models.Artifact{ArtifactType: typ, RiskScore: score, Data: data, Timestamp: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func render(t *testing.T, arts []models.Artifact, results ...models.CollectionResult) string {
	t.Helper()
	var buf bytes.Buffer
	if err := WriteHTML(&buf, arts, results, time.Second); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestDeniedPermissionIsNotCalledGranted(t *testing.T) {
	s := Summarize(art("tcc_permission", 0, map[string]interface{}{"service": "kTCCServiceCamera", "client": "x", "decision": "denied"}))
	if strings.Contains(s, "granted") || !strings.Contains(s, "denied") {
		t.Errorf("got %q", s)
	}
}

func TestManagedPermissionShowsBothDecisions(t *testing.T) {
	rows := buildTCC([]models.Artifact{art("tcc_permission", 0, map[string]interface{}{"decision": "denied", "admin_decision": "allowed"})})
	if len(rows) != 1 || rows[0].Decision != "denied (MDM: allowed)" {
		t.Errorf("got %+v", rows)
	}
}

func TestSummaryKeepsTheWholeCommand(t *testing.T) {
	cmd := strings.Repeat("ü", 100) + " | sh"
	if s := Summarize(art("zsh_history", 0, map[string]interface{}{"command": cmd})); !strings.HasSuffix(s, "| sh") || !utf8.ValidString(s) {
		t.Errorf("got %q", s)
	}
}

func TestUnknownStateIsNotCalledDisabled(t *testing.T) {
	for _, c := range []struct {
		typ  string
		data map[string]interface{}
		want string
	}{
		{"firewall_status", map[string]interface{}{"enabled": true}, "enabled"},
		{"firewall_status", map[string]interface{}{"enabled": false}, "DISABLED"},
		{"firewall_status", map[string]interface{}{}, "unknown"},
		{"sip_status", map[string]interface{}{"enabled": false, "state": "custom"}, "PARTLY DISABLED"},
	} {
		if s := Summarize(art(c.typ, 0, c.data)); !strings.HasSuffix(s, ": "+c.want) {
			t.Errorf("%s %v: got %q", c.typ, c.data, s)
		}
	}
}

func TestRiskyConnectionsSurviveTheLimit(t *testing.T) {
	var arts []models.Artifact
	for i := 0; i < maxNetworkRows+50; i++ {
		arts = append(arts, art("network_connection", 0, map[string]interface{}{"remote_addr": fmt.Sprint("10.0.0.", i)}))
	}
	arts = append(arts, art("network_connection", 30, map[string]interface{}{"remote_addr": "203.0.113.66"}))
	html := render(t, arts)
	network := html[strings.Index(html, `<section id="network">`):strings.Index(html, `<section id="logs">`)]
	if !strings.Contains(network, "203.0.113.66") {
		t.Error("the only suspicious connection was cut off")
	}
	if !strings.Contains(html, fmt.Sprintf("%d of %d", maxNetworkRows, maxNetworkRows+51)) {
		t.Error("the report does not say that rows are missing")
	}
}

func TestReportNamesWhatIsMissing(t *testing.T) {
	html := render(t, nil,
		models.CollectionResult{CollectorID: "tcc_permissions", Error: errors.New("operation not permitted <x>")},
		models.CollectionResult{CollectorID: "arp_cache", Error: models.Notice("hidden by macOS")},
		models.CollectionResult{CollectorID: "system_info"})
	for _, want := range []string{"operation not permitted &lt;x&gt;", "hidden by macOS", "1 collector incomplete"} {
		if !strings.Contains(html, want) {
			t.Errorf("%q is missing", want)
		}
	}
}

func TestReportTimesAreUTC(t *testing.T) {
	when := time.Date(2026, 1, 1, 22, 0, 0, 0, time.FixedZone("TEST", -6*3600))
	dated := art("zsh_history", 0, map[string]interface{}{"command": "dated"})
	dated.EventTime = &when
	html := render(t, []models.Artifact{dated, art("zsh_history", 0, map[string]interface{}{"command": "undated"})})
	if !strings.Contains(html, "2026-01-02 04:00:00") || !strings.Contains(html, "UTC") {
		t.Error("time is not in UTC or not marked as such")
	}
	if strings.Contains(html, "2026-01-01 00:00:00") {
		t.Error("the collection time is shown as the time of the event")
	}
}

func TestTimelineKeepsTheNewestEvents(t *testing.T) {
	old := maxTimelineRows
	maxTimelineRows = 3
	defer func() { maxTimelineRows = old }()
	var arts []models.Artifact
	for i := 1; i <= 5; i++ {
		when := time.Date(2020+i, 1, 1, 0, 0, 0, 0, time.UTC)
		a := art("install_log", 0, map[string]interface{}{"path": "/x"})
		a.EventTime = &when
		arts = append(arts, a)
	}
	data := buildReportData(arts, nil, 0)
	if n := len(data.AllTimeline); n != 3 || !strings.HasPrefix(data.AllTimeline[2].EventTime, "2025") || !strings.HasPrefix(data.AllTimeline[0].EventTime, "2023") {
		t.Errorf("%d rows: %+v", n, data.AllTimeline)
	}
	if !strings.Contains(strings.Join(data.Limits, ";"), "newest 3 of 5") {
		t.Errorf("the limit is not named: %q", data.Limits)
	}
}

func TestActivityLimitIsSharedAndNamed(t *testing.T) {
	old := maxActivityRows
	maxActivityRows = 4
	defer func() { maxActivityRows = old }()
	var arts []models.Artifact
	for i := 0; i < 10; i++ {
		when := time.Date(2026, 1, 1+i, 0, 0, 0, 0, time.UTC)
		for _, typ := range []string{"safari_history", "chrome_history"} {
			if typ == "chrome_history" && i > 1 {
				continue
			}
			a := art(typ, 0, map[string]interface{}{"url": typ})
			a.EventTime = &when
			arts = append(arts, a)
		}
	}
	data := buildReportData(arts, nil, 0)
	count := map[string]int{}
	for _, r := range data.BrowserHistory {
		count[r.ArtifactType]++
	}
	if count["safari_history"] != 2 || count["chrome_history"] != 2 || !strings.HasPrefix(data.BrowserHistory[0].EventTime, "2026-01-10") {
		t.Errorf("got %v, first %+v", count, data.BrowserHistory[0])
	}
	if !strings.Contains(strings.Join(data.Limits, ";"), "4 of 12") {
		t.Errorf("the limit is not named: %q", data.Limits)
	}
}

func TestUnusualAccountsComeFirst(t *testing.T) {
	user := func(name string, more map[string]interface{}) models.Artifact {
		d := map[string]interface{}{"username": name, "account_exists": true}
		for k, v := range more {
			d[k] = v
		}
		return art("user_account", 0, d)
	}
	html := render(t, []models.Artifact{
		user("_www", map[string]interface{}{"service_account": true}),
		user("alice", map[string]interface{}{"uid": "501"}),
		user("ghost", map[string]interface{}{"hidden": true, "uid": "0"}),
		user("gone", map[string]interface{}{"account_exists": false}),
		user("root", map[string]interface{}{"hidden": true, "uid": "0"}),
	})
	last := -1
	for _, want := range []string{"ghost", "has the rights of root, hidden", "gone", "home directory without an account", "alice", "root", "_www", "looks like a service account of macOS"} {
		i := strings.Index(html[last+1:], ">"+want+"<")
		if i < 0 {
			t.Fatalf("%q is missing or in the wrong place", want)
		}
		last += 1 + i
	}
}

func TestLinesThatWereNotUnderstoodAreShown(t *testing.T) {
	for _, typ := range []string{"system_extension", "kernel_extension"} {
		a := art(typ, 0, map[string]interface{}{"raw_line": "strange line"})
		if s := Summarize(a); !strings.Contains(s, "strange line") {
			t.Errorf("summary: %q", s)
		}
		if rows := buildPersistence([]models.Artifact{a}); len(rows) != 1 || rows[0].Name != "strange line" {
			t.Errorf("rows: %+v", rows)
		}
	}
}
