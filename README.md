# triagectl

A fast, single-binary macOS triage tool for Digital Forensics and Incident Response (DFIR). 26 collectors, automated analysis, and outputs to SQLite, CSV, HTML, and Timesketch-compatible timeline formats.

## Features

- **26 collectors** covering persistence, user activity, network, security posture, and more
- **Automated analysis** -- suspicious process detection, network anomaly scoring, persistence analysis
- **IOC matching** of the collected data against a custom indicator file (IPs, domains, hashes, paths)
- **Multiple output formats** -- SQLite, CSV, interactive HTML report, Timesketch timeline
- **Concurrent collection** with configurable parallelism and per-collector timeouts
- **Single binary** -- no Python, no agents, no runtime dependencies on the target system
- **Root-aware** -- collects what it can without root, unlocks more with `sudo`

## Quick Start

```bash
# Build
go build -o triagectl ./cmd/triagectl

# Run all collectors
./triagectl

# Run with HTML report + timeline
./triagectl --html --timeline

# Run specific collectors only
./triagectl --collectors system_info,launch_agents,browser_history --html

# Match artifacts against an IOC file
./triagectl --ioc-file indicators.txt --html --timeline
```

## Installation

### From Source

Requires Go 1.26+ and CGO (for SQLite). A binary that you build yourself is meant for the macOS version it was built on. The release binaries run on macOS 12 and later; to build such a binary, use Go 1.26 and the variables from `.github/workflows/release.yml`.

```bash
git clone https://github.com/plonxyz/triagectl.git
cd triagectl
go mod download
go build -o triagectl ./cmd/triagectl
```

### Release Build

```bash
go build -ldflags="-s -w" -o triagectl ./cmd/triagectl
```

## Permissions

triagectl collects what it may read and names what is missing: on the terminal, in the report and in the table `collector_runs` of the database.

- **Full Disk Access** for the program that starts triagectl (Terminal, iTerm, your MDM agent): needed for Safari history, KnowledgeC and the TCC databases. `sudo` alone does not replace it. Set it in System Settings > Privacy & Security > Full Disk Access.
- **sudo**: needed for background items (`login_items`), `fsevents`, and the connections and working directories of other users' processes.

## Collectors

"Partial" means that root adds something. FDA stands for Full Disk Access.

### System

| Collector | Description | Root |
|---|---|---|
| `system_info` | OS version, hardware, uptime, serial number | No |
| `running_processes` | All processes with CPU, memory, network connections | Partial |
| `network_connections` | Active TCP/UDP connections | Partial |
| `network_interfaces` | Interfaces, routing table, DNS configuration | No |
| `user_accounts` | All local accounts, including hidden ones (service accounts of macOS are marked), and home directories without an account | No |

### Persistence

| Collector | Description | Root |
|---|---|---|
| `launch_agents` | LaunchAgents and LaunchDaemons (user and system) | No |
| `scheduled_tasks` | Cron jobs, at jobs, periodic tasks | Partial |
| `login_items` | Login items and background task management entries | Partial |

### User Activity

| Collector | Description | Root |
|---|---|---|
| `browser_history` | Safari and Chrome browsing history (all Chrome profiles) | FDA |
| `recent_files` | The 500 most recently modified files each in Downloads, Desktop, Documents | No |
| `shell_history` | Bash and Zsh command history, including Terminal sessions | No |
| `quarantine_events` | macOS quarantine database (downloaded files) | No |
| `knowledgec` | App usage and screen time from KnowledgeC.db | FDA |

### Security & Privacy

| Collector | Description | Root |
|---|---|---|
| `tcc_permissions` | TCC privacy permissions of the system and the user (see below for macOS 27) | FDA |
| `ssh_config` | SSH keys, config, known hosts, authorized keys | No |
| `gatekeeper` | Gatekeeper, XProtect, and SIP status | No |
| `firewall` | Application firewall configuration | No |
| `filevault` | FileVault disk encryption status | No |
| `extensions` | System extensions, kernel extensions, third-party extensions | No |
| `environment` | Environment variables (flags suspicious ones like DYLD_INSERT_LIBRARIES, hides passwords and tokens that it can recognise) | No |

Since macOS 27, no other program can read the permissions that a user granted (camera, microphone, contacts, folders and others), not even with Full Disk Access. On a Mac that is managed (MDM), `tcc_permissions` asks `tccutil list` instead. That does not work on macOS 27.0, and only for a user who is logged in at the screen. These entries have the `database_type` `tccutil` and no time, and they do not tell whether the user or an MDM profile decided. `unknown` means that `tccutil` names the program but no decision, for example because the program was deleted. In all other cases, the collector says that the permissions are missing. The database of the system (Full Disk Access, Accessibility, Screen Recording and others) can still be read.

### Network

| Collector | Description | Root |
|---|---|---|
| `arp_cache` | ARP cache entries for network mapping (macOS 15+ may hide them) | No |
| `open_files` | Open network files and connections via lsof | Partial |

### Logs

| Collector | Description | Root |
|---|---|---|
| `installed_apps` | Installed applications (system and user) | No |
| `system_logs` | Crash reports and diagnostic logs | Partial |
| `unified_logs` | Unified log of the last hour, the newest 5000 entries each for security, network, process, errors | No |
| `fsevents` | File system events via fs_usage | **Yes** |

## Output Formats

Running `./triagectl` always produces a SQLite database. Additional formats are opt-in:

```
triagectl-output/
  hostname-20260208-143022/
    artifacts.db             # Always: SQLite with indexed columns
    artifacts.csv            # --csv
    report.html              # --html (self-contained, no external deps)
    timeline.csv             # --timeline (Timesketch CSV format)
```

Only the user who runs triagectl can read the output. After `sudo` that is root; with `--chown`, triagectl gives the files to the user who ran `sudo`. Do not use `chown -R` on the directory afterwards if the examined user could have changed it. On volumes without file owners, such as a USB stick with exFAT, everybody with access to the volume can read the output.

Each result is written to the database as soon as its collector ends, so an aborted run keeps what was there. Ctrl-C stops the collection and still writes all output files, and so does a lost connection; a second Ctrl-C quits at once.

All times are in UTC. `event_time` is the time of the event itself and `NULL` if it is not known. `timestamp` is the time of the collection.

### Limits

Files of the examined user can be traps, so triagectl limits what it takes from one source: 200,000 entries and 64 MB of text from a history, a list or a database, and databases of up to 2 GB. Of histories and databases it keeps the newest entries. With `sudo`, it follows a link in the home directory only to files and folders of the owner of that directory; otherwise the user could have files copied that only root may read. Whatever is left out makes the collector `incomplete` and is named. Two limits are fixed and make it only `limited`: 5000 log entries per category and 500 recent files per folder.

### HTML Report

The `--html` flag generates a self-contained interactive report with:

- Security posture overview (Gatekeeper, SIP, Firewall, FileVault)
- Findings sorted by risk score with expandable raw data
- TCC privacy permissions
- User accounts and SSH configuration
- Running processes with risk scoring
- Persistence mechanisms (LaunchAgents/Daemons, cron, login items)
- Browser history (Safari + Chrome), shell history, downloads
- Network connections and configuration
- Unified logs and crash reports
- Full event timeline
- Per-collector execution statistics

### Timesketch Timeline

The `--timeline` flag produces a CSV file importable directly into [Timesketch](https://timesketch.org/) via the web UI:

```csv
message,datetime,timestamp,timestamp_desc,collector_id,artifact_type,hostname,risk_score,data
"Launch agent: com.example.plist at /Library/LaunchAgents/",2026-02-06T19:01:01.000000+00:00,1770404461000000,Persistence Modified,launch_agents,system_launch_agent,MacBook-Pro.local,30,"{...}"
```

The first four columns (`message`, `datetime`, `timestamp`, `timestamp_desc`) are the mandatory Timesketch fields. For artifacts without a time of their own, `timestamp_desc` is `Collection Time`. Additional columns are imported as extra attributes.

## Analysis Engine

Every collected artifact passes through the analysis pipeline before output:

| Analyzer | What It Does |
|---|---|
| **Suspicious Process** | Scores processes running from /tmp, known offensive tools (nc, nmap, ...), hidden process names, root processes in user directories |
| **Network Anomaly** | Flags connections to common C2 ports (4444, 5555, 1337, ...), IRC, Tor SOCKS (9050/9150), high connection counts |
| **Persistence Anomaly** | Scores persistence entries: recently modified plists, cron jobs that point to /tmp or pipe curl into a shell. It does not read which program a LaunchAgent or a background item starts |
| **IOC Matcher** | Matches IPs, domains, hashes, and file paths from a user-supplied indicator file (risk score 90). Files are not hashed, so a hash matches only where it appears in collected text such as a command or a URL |

Risk scores range from 0-100. Findings with score >= 40 appear in the report's Findings section.

## IOC Matching

Supply a text file with one indicator per line. Lines starting with `#` are comments. Types are auto-detected:

```
# indicators.txt
192.168.1.100
evil-domain.com
44d88612fea8a8f36de82e1278abb02f
/tmp/.hidden/payload
```

```bash
./triagectl --ioc-file indicators.txt --html
```

Matches tag the artifact with the specific IOC (e.g. `ioc_match:domain:evil-domain.com`) and set a risk score of 90.

## CLI Reference

```
Usage: ./triagectl [flags]

Flags:
  --output <dir>              Output directory (default: ./triagectl-output)
  --collectors <ids>          Comma-separated collector IDs (default: all)
  --collector-timeout <sec>   Per-collector timeout (default: 60)
  --concurrency <n>           Max parallel collectors (default: 4)
  --timeout <sec>             Global timeout (default: 300)
  --csv                       Enable CSV output
  --html                      Generate HTML report
  --timeline                  Generate Timesketch timeline
  --ioc-file <path>           Path to IOC indicator file
  --chown                     After sudo, give the output files to the user who ran sudo
  --list                      List available collectors and exit
  --version                   Show version and exit
```

Exit codes:

| Code | Meaning |
|---|---|
| 0 | Everything was collected, apart from the points marked `[i]`: what always needs root, what this macOS version no longer offers, and the two fixed limits for log entries and recent files |
| 1 | The output could not be written completely, or the IOC file could not be read and nothing was collected |
| 2 | Wrong arguments, for example an unknown collector ID |
| 3 | At least one collector could not get everything, for example because Full Disk Access or a read permission is missing |
| 130 | Stopped by a signal; what was there is saved |

## Querying with SQLite

```bash
sqlite3 artifacts.db
```

```sql
-- What is missing, and why
SELECT collector_id, status, message
FROM collector_runs WHERE status <> 'ok';

-- High-risk findings
SELECT artifact_type, risk_score, tags,
       json_extract(data, '$.name') AS name
FROM artifacts WHERE risk_score >= 40
ORDER BY risk_score DESC;

-- Persistence mechanisms
SELECT artifact_type,
       json_extract(data, '$.name') AS name,
       json_extract(data, '$.path') AS path
FROM artifacts WHERE artifact_type LIKE '%launch%';

-- External network connections
SELECT json_extract(data, '$.remote_addr') AS remote_ip,
       json_extract(data, '$.remote_port') AS remote_port,
       json_extract(data, '$.status') AS status
FROM artifacts
WHERE artifact_type = 'network_connection'
  AND json_extract(data, '$.remote_addr') NOT IN ('', '::1')
  AND json_extract(data, '$.remote_addr') NOT LIKE '127.%';

-- Browser history
SELECT json_extract(data, '$.url') AS url,
       json_extract(data, '$.title') AS title,
       event_time AS visited
FROM artifacts
WHERE artifact_type IN ('safari_history', 'chrome_history')
ORDER BY visited DESC LIMIT 20;

-- Downloaded files (quarantine)
SELECT json_extract(data, '$.data_url') AS file,
       json_extract(data, '$.origin_url') AS source,
       json_extract(data, '$.agent_name') AS app
FROM artifacts WHERE artifact_type = 'quarantine_event';

-- TCC privacy permissions
SELECT json_extract(data, '$.client') AS app,
       json_extract(data, '$.service') AS permission,
       json_extract(data, '$.decision') AS decision
FROM artifacts WHERE artifact_type = 'tcc_permission';
```

## Extending

Add a new collector by creating a file in `internal/collectors/` implementing the `Collector` interface:

```go
type MyCollector struct{}

func (c *MyCollector) ID() string          { return "my_collector" }
func (c *MyCollector) Name() string        { return "My Collector" }
func (c *MyCollector) Description() string { return "Collects something useful" }
func (c *MyCollector) RequiresRoot() bool  { return false }

func (c *MyCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
    // Collection logic
    return artifacts, nil
}
```

Return what you have together with an error if something is missing. Read files of the examined user only through `internal/evidence` and start macOS tools only through `internal/syscmd`: such files can be traps, and `PATH` cannot be trusted.

Then add `&MyCollector{}` to the `Registry` slice in `internal/collectors/collector.go`.

## Project Structure

```
cmd/triagectl/                 CLI entry point and orchestration
internal/
  collectors/                  26 artifact collectors
  evidence/                    Safe access to files and databases of the examined user
  syscmd/                      Starts macOS tools by absolute path
  analysis/                    Analysis pipeline (4 analyzers)
  models/                      Core data model
  output/                      Writers (SQLite, CSV, timeline)
  report/                      HTML report generator + template
  progress/                    Terminal progress display
```

## License

GPL-3.0, see [LICENSE](LICENSE)

## Disclaimer
This is a personal project. Not affiliated with my employer.

This tool is intended for authorized forensic investigations and incident response only. Always obtain proper authorization before running on any system.
