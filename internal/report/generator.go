package report

import (
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/models"
)

//go:embed report_template.html
var templateFS embed.FS

// The report shows at most this many rows per section. What is left out
// is named in the report and is in the database.
var (
	maxActivityRows = 5000
	maxNetworkRows  = 2000
	maxLogRows      = 2000
	maxTimelineRows = 10000
)

// CollectorStat holds per-collector statistics
type CollectorStat struct {
	ID       string
	Count    int
	Duration string
	Status   string // ok, limited, incomplete or failed
	Message  string
}

// SecurityPostureItem represents a security setting status
type SecurityPostureItem struct {
	Name  string
	State string
}

// FindingRow represents a row in the findings table
type FindingRow struct {
	ArtifactType string
	CollectorID  string
	Summary      string
	RiskScore    int
	Tags         []string
	DataJSON     string
}

// TimelineRow is a simplified timeline entry for the template
type TimelineRow struct {
	EventTime    string
	ArtifactType string
	CollectorID  string
	Summary      string
}

// PersistenceRow represents a persistence mechanism
type PersistenceRow struct {
	ArtifactType string
	Name         string
	Path         string
	Program      string
	RiskScore    int
}

// NetworkRow is a network artifact for the report
type NetworkRow struct {
	ArtifactType string
	Summary      string
	RiskScore    int
}

// ProcessRow represents a process entry
type ProcessRow struct {
	PID       string
	PPID      string
	Name      string
	User      string
	Exe       string
	CPU       string
	Mem       string
	RiskScore int
}

// UserActivityRow represents user activity
type UserActivityRow struct {
	ArtifactType string
	Summary      string
	EventTime    string
}

// UserAccountRow represents a local user account
type UserAccountRow struct {
	Username string
	RealName string
	UID      string
	Home     string
	Shell    string
	Note     string // why the account is unusual
}

// TCCRow represents a TCC privacy permission entry
type TCCRow struct {
	Service  string
	Client   string
	Decision string
	DBType   string
}

// SSHRow represents an SSH artifact
type SSHRow struct {
	ArtifactType string
	Path         string
	Detail       string
	RiskScore    int
}

// InstalledAppRow represents an installed application
type InstalledAppRow struct {
	Name    string
	Path    string
	ModTime string
	Source  string
}

// LogRow represents a log entry
type LogRow struct {
	ArtifactType string
	Summary      string
	Time         string
}

// EnvironmentRow represents an environment variable
type EnvironmentRow struct {
	Key       string
	Value     string
	Reason    string
	RiskScore int
}

// ReportData is the full data model passed to the HTML template
type ReportData struct {
	// System profile
	Hostname       string
	OS             string
	OSVersion      string
	BuildVersion   string
	KernelVersion  string
	SerialNumber   string
	Architecture   string
	NumCPUs        string
	Uptime         string
	GeneratedAt    string
	TotalArtifacts int
	CollectorsRun  int
	Duration       string

	// Findings count
	FindingsCount int

	// Sections (FOR518-aligned)
	SecurityPosture []SecurityPostureItem
	TCCPermissions  []TCCRow
	Environment     []EnvironmentRow
	Findings        []FindingRow
	UserAccounts    []UserAccountRow
	SSHArtifacts    []SSHRow
	Processes       []ProcessRow
	InstalledApps   []InstalledAppRow
	Persistence     []PersistenceRow
	BrowserHistory  []UserActivityRow
	ShellHistory    []UserActivityRow
	Downloads       []UserActivityRow
	AppUsage        []UserActivityRow
	Network         []NetworkRow
	Logs            []LogRow
	AllTimeline     []TimelineRow
	CollectorStats  []CollectorStat

	// What the reader must know about gaps
	Incomplete int
	Limits     []string
}

// WriteHTML writes the HTML report.
func WriteHTML(out io.Writer, artifacts []models.Artifact, results []models.CollectionResult, duration time.Duration) error {
	tmpl, err := template.ParseFS(templateFS, "report_template.html")
	if err != nil {
		return fmt.Errorf("parsing template: %w", err)
	}
	return tmpl.Execute(out, buildReportData(artifacts, results, duration))
}

func buildReportData(artifacts []models.Artifact, results []models.CollectionResult, duration time.Duration) ReportData {
	hostname := ""
	osName := "macOS"
	osVersion := ""
	buildVersion := ""
	kernelVersion := ""
	serialNumber := ""
	architecture := ""
	numCPUs := ""
	uptime := ""

	// Extract system profile
	for _, a := range artifacts {
		if a.ArtifactType == "system_info" {
			hostname = a.Hostname
			osName = getStr(a.Data, "platform")
			osVersion = getStr(a.Data, "platform_version")
			buildVersion = getStr(a.Data, "build_version")
			kernelVersion = getStr(a.Data, "kernel_version")
			serialNumber = getStr(a.Data, "serial_number")
			architecture = getStr(a.Data, "architecture")
			numCPUs = getStr(a.Data, "num_cpus")
			if secs := getStr(a.Data, "uptime_seconds"); secs != "" {
				if d, err := time.ParseDuration(secs + "s"); err == nil {
					days := int(d.Hours()) / 24
					hours := int(d.Hours()) % 24
					uptime = fmt.Sprintf("%dd %dh", days, hours)
				}
			}
			break
		}
	}
	if hostname == "" {
		hostname, _ = os.Hostname()
	}
	if osName == "" {
		osName = "macOS"
	}

	data := ReportData{
		Hostname:       hostname,
		OS:             osName,
		OSVersion:      osVersion,
		BuildVersion:   buildVersion,
		KernelVersion:  kernelVersion,
		SerialNumber:   serialNumber,
		Architecture:   architecture,
		NumCPUs:        numCPUs,
		Uptime:         uptime,
		GeneratedAt:    time.Now().UTC().Format("2006-01-02 15:04:05 MST"),
		TotalArtifacts: len(artifacts),
		CollectorsRun:  len(results),
		Duration:       duration.Round(time.Millisecond).String(),
	}

	// Count findings (risk score >= 40)
	for _, a := range artifacts {
		if a.RiskScore >= 40 {
			data.FindingsCount++
		}
	}

	// FOR518-aligned sections
	data.SecurityPosture = buildSecurityPosture(artifacts)
	data.TCCPermissions = buildTCC(artifacts)
	data.Environment = buildEnvironment(artifacts)
	data.Findings = buildFindings(artifacts)
	data.UserAccounts = buildUserAccounts(artifacts)
	data.SSHArtifacts = buildSSH(artifacts)
	data.Processes = buildProcesses(artifacts)
	data.InstalledApps = buildInstalledApps(artifacts)
	data.Persistence = buildPersistence(artifacts)
	data.BrowserHistory = data.activity(artifacts, "Browser history", "safari_history", "chrome_history")
	data.ShellHistory = data.activity(artifacts, "Shell history", "bash_history", "zsh_history")
	data.Downloads = data.activity(artifacts, "Downloads and files", "quarantine_event", "recent_file")
	data.AppUsage = data.activity(artifacts, "App usage", "app_usage")
	data.Network = limit(&data, "Network", buildNetwork(artifacts), maxNetworkRows)
	data.Logs = limit(&data, "Logs", buildLogs(artifacts), maxLogRows)

	// Without an own time an artifact does not belong in the timeline.
	timeline := buildTimeline(artifacts)
	if n := len(timeline); n > maxTimelineRows {
		data.Limits = append(data.Limits, fmt.Sprintf("Timeline: the newest %d of %d events", maxTimelineRows, n))
		timeline = timeline[n-maxTimelineRows:]
	}
	data.AllTimeline = timeline

	data.CollectorStats = buildCollectorStats(results)
	for _, c := range data.CollectorStats {
		if c.Status == "incomplete" || c.Status == "failed" {
			data.Incomplete++
		}
	}
	return data
}

// limit cuts a section and says so in the report.
func limit[T any](data *ReportData, name string, rows []T, max int) []T {
	if len(rows) <= max {
		return rows
	}
	data.Limits = append(data.Limits, fmt.Sprintf("%s: %d of %d rows", name, max, len(rows)))
	return rows[:max]
}

func buildSecurityPosture(artifacts []models.Artifact) []SecurityPostureItem {
	var items []SecurityPostureItem

	posture := map[string]string{
		"gatekeeper_status": "Gatekeeper",
		"sip_status":        "System Integrity Protection (SIP)",
		"firewall_status":   "Application Firewall",
		"filevault_status":  "FileVault Disk Encryption",
	}

	for _, a := range artifacts {
		if name, ok := posture[a.ArtifactType]; ok {
			items = append(items, SecurityPostureItem{Name: name, State: securityState(a.Data)})
		}
	}

	return items
}

func buildFindings(artifacts []models.Artifact) []FindingRow {
	var findings []FindingRow

	for _, a := range artifacts {
		if a.RiskScore >= 40 { // medium and above
			dataJSON, _ := json.MarshalIndent(a.Data, "", "  ")
			findings = append(findings, FindingRow{
				ArtifactType: a.ArtifactType,
				CollectorID:  a.CollectorID,
				Summary:      Summarize(a),
				RiskScore:    a.RiskScore,
				Tags:         a.Tags,
				DataJSON:     string(dataJSON),
			})
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		return findings[i].RiskScore > findings[j].RiskScore
	})

	return findings
}

func buildTimeline(artifacts []models.Artifact) []TimelineRow {
	var dated []models.Artifact
	for _, a := range artifacts {
		if a.EventTime != nil {
			dated = append(dated, a)
		}
	}
	sort.SliceStable(dated, func(i, j int) bool { return dated[i].EventTime.Before(*dated[j].EventTime) })
	rows := make([]TimelineRow, len(dated))
	for i, a := range dated {
		rows[i] = TimelineRow{
			EventTime: eventTime(a), ArtifactType: a.ArtifactType, CollectorID: a.CollectorID, Summary: Summarize(a),
		}
	}
	return rows
}

// eventTime is empty if nobody knows when it happened.
func eventTime(a models.Artifact) string {
	if a.EventTime == nil {
		return ""
	}
	return a.EventTime.UTC().Format("2006-01-02 15:04:05")
}

func buildPersistence(artifacts []models.Artifact) []PersistenceRow {
	var rows []PersistenceRow

	persistTypes := map[string]bool{
		"user_launch_agent": true, "system_launch_agent": true, "system_launch_daemon": true,
		"login_item_btm": true, "login_item_backgrounditems": true,
		"user_crontab": true, "system_cron": true, "at_job": true,
		"system_extension": true, "kernel_extension": true, "library_extension": true,
	}

	for _, a := range artifacts {
		if !persistTypes[a.ArtifactType] {
			continue
		}
		// The keys with capitals come from sfltool.
		name := firstString(a.Data, "name", "identifier", "Name", "Identifier", "raw_line", "file")
		path := firstString(a.Data, "path", "URL")
		program := firstString(a.Data, "program", "program_arguments", "content", "entry", "Executable Path")
		rows = append(rows, PersistenceRow{
			ArtifactType: a.ArtifactType,
			Name:         name,
			Path:         path,
			Program:      program,
			RiskScore:    a.RiskScore,
		})
	}

	return rows
}

func buildNetwork(artifacts []models.Artifact) []NetworkRow {
	var rows []NetworkRow

	netTypes := map[string]bool{
		"network_connection": true, "network_interface": true,
		"arp_entry": true, "open_network_file": true,
		"routing_table_entry": true, "dns_config": true, "dns_config_scutil": true,
	}

	for _, a := range artifacts {
		if !netTypes[a.ArtifactType] {
			continue
		}
		rows = append(rows, NetworkRow{
			ArtifactType: a.ArtifactType,
			Summary:      Summarize(a),
			RiskScore:    a.RiskScore,
		})
	}

	sort.SliceStable(rows, func(i, j int) bool { return rows[i].RiskScore > rows[j].RiskScore })
	return rows
}

func buildProcesses(artifacts []models.Artifact) []ProcessRow {
	var rows []ProcessRow

	for _, a := range artifacts {
		if a.ArtifactType != "running_process" {
			continue
		}
		rows = append(rows, ProcessRow{
			PID:       getStr(a.Data, "pid"),
			PPID:      getStr(a.Data, "ppid"),
			Name:      getStr(a.Data, "name"),
			User:      getStr(a.Data, "username"),
			Exe:       getStr(a.Data, "exe"),
			CPU:       getStr(a.Data, "cpu_percent"),
			Mem:       getStr(a.Data, "memory_percent"),
			RiskScore: a.RiskScore,
		})
	}

	// Sort: flagged processes first
	sort.Slice(rows, func(i, j int) bool {
		return rows[i].RiskScore > rows[j].RiskScore
	})

	return rows
}

// activity lists artifacts of the given types, the newest first. Each
// type gets the same share, so that none pushes out the others.
func (data *ReportData) activity(artifacts []models.Artifact, name string, types ...string) []UserActivityRow {
	var rows []UserActivityRow
	total := 0
	for _, typ := range types {
		var typed []UserActivityRow
		// A history file has its newest line at the end.
		for i := len(artifacts) - 1; i >= 0; i-- {
			if a := artifacts[i]; a.ArtifactType == typ {
				typed = append(typed, UserActivityRow{ArtifactType: typ, Summary: Summarize(a), EventTime: eventTime(a)})
			}
		}
		sortNewestFirst(typed)
		total += len(typed)
		if share := maxActivityRows / len(types); len(typed) > share {
			typed = typed[:share]
		}
		rows = append(rows, typed...)
	}
	sortNewestFirst(rows)
	if len(rows) < total {
		data.Limits = append(data.Limits, fmt.Sprintf("%s: %d of %d rows", name, len(rows), total))
	}
	return rows
}

func sortNewestFirst(rows []UserActivityRow) {
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].EventTime > rows[j].EventTime })
}

// buildUserAccounts puts unusual accounts first and the many service
// accounts of macOS last.
func buildUserAccounts(artifacts []models.Artifact) []UserAccountRow {
	var unusual, rows, service []UserAccountRow
	for _, a := range artifacts {
		if a.ArtifactType != "user_account" {
			continue
		}
		row := UserAccountRow{
			Username: getStr(a.Data, "username"),
			RealName: getStr(a.Data, "real_name"),
			UID:      getStr(a.Data, "uid"),
			Home:     getStr(a.Data, "home_dir"),
			Shell:    getStr(a.Data, "shell"),
		}
		if a.Data["service_account"] == true {
			row.Note = "looks like a service account of macOS"
			service = append(service, row)
			continue
		}
		var notes []string
		if row.Username != "root" {
			if row.UID == "0" {
				notes = append(notes, "has the rights of root")
			}
			if a.Data["hidden"] == true {
				notes = append(notes, "hidden")
			}
			if a.Data["account_exists"] == false {
				notes = append(notes, "home directory without an account")
			}
		}
		if row.Note = strings.Join(notes, ", "); row.Note != "" {
			unusual = append(unusual, row)
		} else {
			rows = append(rows, row)
		}
	}
	return slices.Concat(unusual, rows, service)
}

func buildTCC(artifacts []models.Artifact) []TCCRow {
	var rows []TCCRow
	for _, a := range artifacts {
		if a.ArtifactType != "tcc_permission" {
			continue
		}
		decision := getStr(a.Data, "decision")
		if admin := getStr(a.Data, "admin_decision"); admin != "" {
			decision += " (MDM: " + admin + ")"
		}
		rows = append(rows, TCCRow{
			Service:  getStr(a.Data, "service"),
			Client:   getStr(a.Data, "client"),
			Decision: decision,
			DBType:   getStr(a.Data, "database_type"),
		})
	}
	return rows
}

func buildSSH(artifacts []models.Artifact) []SSHRow {
	var rows []SSHRow
	sshTypes := map[string]bool{
		"ssh_private_key": true, "ssh_public_key": true,
		"ssh_config": true, "ssh_known_host": true, "ssh_authorized_key": true,
	}
	for _, a := range artifacts {
		if !sshTypes[a.ArtifactType] {
			continue
		}
		rows = append(rows, SSHRow{
			ArtifactType: a.ArtifactType,
			Path:         getStr(a.Data, "path"),
			Detail:       Summarize(a),
			RiskScore:    a.RiskScore,
		})
	}
	return rows
}

func buildInstalledApps(artifacts []models.Artifact) []InstalledAppRow {
	var rows []InstalledAppRow
	for _, a := range artifacts {
		source := ""
		switch a.ArtifactType {
		case "system_application":
			source = "System"
		case "user_application":
			source = "User"
		default:
			continue
		}
		rows = append(rows, InstalledAppRow{
			Name:    getStr(a.Data, "name"),
			Path:    getStr(a.Data, "path"),
			ModTime: getStr(a.Data, "mod_time"),
			Source:  source,
		})
	}
	sort.Slice(rows, func(i, j int) bool {
		return rows[i].Name < rows[j].Name
	})
	return rows
}

func buildLogs(artifacts []models.Artifact) []LogRow {
	var rows []LogRow
	logTypes := map[string]bool{
		"unified_log_security": true, "unified_log_network": true,
		"unified_log_process": true, "unified_log_errors": true,
		"user_crash_report": true, "system_crash_report": true,
		"install_log": true,
	}
	for _, a := range artifacts {
		if !logTypes[a.ArtifactType] {
			continue
		}
		rows = append(rows, LogRow{
			ArtifactType: a.ArtifactType,
			Summary:      Summarize(a),
			Time:         eventTime(a),
		})
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Time > rows[j].Time })
	return rows
}

func buildEnvironment(artifacts []models.Artifact) []EnvironmentRow {
	var rows []EnvironmentRow
	for _, a := range artifacts {
		if a.ArtifactType != "env_variable" && a.ArtifactType != "env_variable_suspicious" {
			continue
		}
		rows = append(rows, EnvironmentRow{
			Key:       getStr(a.Data, "key"),
			Value:     getStr(a.Data, "value"),
			Reason:    getStr(a.Data, "suspicious_reason"),
			RiskScore: a.RiskScore,
		})
	}
	// Suspicious first
	sort.Slice(rows, func(i, j int) bool {
		return rows[i].RiskScore > rows[j].RiskScore
	})
	return rows
}

func buildCollectorStats(results []models.CollectionResult) []CollectorStat {
	var stats []CollectorStat

	for _, r := range results {
		stat := CollectorStat{
			ID: r.CollectorID, Count: len(r.Artifacts),
			Duration: r.Duration.Round(time.Millisecond).String(), Status: r.Status(),
		}
		if r.Error != nil {
			stat.Message = r.Error.Error()
		}
		stats = append(stats, stat)
	}

	return stats
}

func getStr(d map[string]interface{}, key string) string {
	if v, ok := d[key]; ok {
		return fmt.Sprintf("%v", v)
	}
	return ""
}
