package collectors

import (
	"context"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/shirou/gopsutil/v4/process"

	"github.com/plonxyz/triagectl/internal/models"
	"github.com/plonxyz/triagectl/internal/syscmd"
)

type RunningProcessesCollector struct{}

func (c *RunningProcessesCollector) ID() string   { return "running_processes" }
func (c *RunningProcessesCollector) Name() string { return "Running Processes" }
func (c *RunningProcessesCollector) Description() string {
	return "Collects all running processes"
}
func (c *RunningProcessesCollector) RequiresRoot() bool { return false }

func (c *RunningProcessesCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	// ps may see every process, even without root. Its column comm is
	// not used: that is argv[0], which the process chooses itself.
	var p problems
	names := p.output(ctx, "ps", "-axww", "-o", "pid=,ppid=,uid=,lstart=,%cpu=,%mem=,rss=,ucomm=")
	args := p.output(ctx, "ps", "-axww", "-o", "pid=,args=")
	conns, err := listConnections(ctx)
	p.add(err)
	count := map[int32]int{}
	for _, n := range conns {
		count[n.PID]++
	}

	var arts []models.Artifact
	procs, bad := parsePS(names, args)
	p.notUnderstood("ps", bad)
	parent := map[int32]int32{}
	for _, proc := range procs {
		parent[proc.PID] = proc.PPID
	}
	own := func(pid int32) bool {
		for range 10 { // ps can show a circle if numbers are used again
			if syscmd.IsOwn(int(pid)) {
				return true
			}
			pid = parent[pid]
		}
		return false
	}
	for _, proc := range procs {
		if own(proc.PID) {
			continue
		}
		// The kernel gives no path if the program was deleted. Then it
		// stays empty, and the analysis marks the process.
		handle := &process.Process{Pid: proc.PID}
		exe, _ := handle.ExeWithContext(ctx)
		name := proc.Name
		if exe != "" {
			name = filepath.Base(exe)
		}
		cwd, _ := handle.CwdWithContext(ctx) // other users: only as root
		data := map[string]interface{}{
			"pid": proc.PID, "ppid": proc.PPID, "name": name, "exe": exe,
			"cmdline": proc.Args, "username": proc.User, "cwd": cwd,
			"cpu_percent": proc.CPU, "memory_percent": proc.Mem, "memory_rss_bytes": proc.RSS,
			"num_connections": count[proc.PID],
		}
		a := artifact(c, "running_process", "", nil, data)
		if start := proc.Start; !start.IsZero() {
			a.EventTime = &start
			data["create_time"] = utc(start)
		}
		arts = append(arts, a)
	}
	return arts, p.err()
}

type psEntry struct {
	PID, PPID  int32
	User       string
	Start      time.Time
	CPU, Mem   float64
	RSS        uint64 // bytes
	Name, Args string
}

// Times are in UTC and English because of the environment in syscmd.
var psLine = regexp.MustCompile(`^\s*(\d+)\s+(\d+)\s+(\d+)\s+\w{3}\s+(\w{3}\s+\d+\s+[\d:]+\s+\d{4})\s+([\d.]+)\s+([\d.]+)\s+(\d+)\s+(.*?)\s*$`)

// maxName is the length up to which the kernel keeps a name.
const maxName = 16

// parsePS also returns how many lines it did not understand.
func parsePS(names, args string) (procs []psEntry, bad int) {
	argsOf := map[string]string{}
	for line := range strings.SplitSeq(args, "\n") {
		pid, rest, _ := strings.Cut(strings.TrimLeft(line, " "), " ")
		argsOf[pid] = strings.TrimSpace(rest)
	}
	users := map[string]string{}
	for line := range strings.SplitSeq(names, "\n") {
		m := psLine.FindStringSubmatch(line)
		if m == nil {
			line = strings.TrimSpace(line)
			last := len(procs) - 1
			switch {
			case line == "":
			case last >= 0 && len(procs[last].Name)+1+len(line) <= maxName:
				procs[last].Name += "\n" + line // a line break in the name
			default:
				bad++
			}
			continue
		}
		if users[m[3]] == "" {
			users[m[3]] = m[3]
			if u, err := user.LookupId(m[3]); err == nil {
				users[m[3]] = u.Username
			}
		}
		pid, _ := strconv.ParseInt(m[1], 10, 32)
		ppid, _ := strconv.ParseInt(m[2], 10, 32)
		start, _ := time.Parse("Jan 2 15:04:05 2006", strings.Join(strings.Fields(m[4]), " "))
		cpu, _ := strconv.ParseFloat(m[5], 64)
		mem, _ := strconv.ParseFloat(m[6], 64)
		rss, _ := strconv.ParseUint(m[7], 10, 64)
		procs = append(procs, psEntry{
			PID: int32(pid), PPID: int32(ppid), User: users[m[3]], Start: start,
			CPU: cpu, Mem: mem, RSS: rss * 1024, Name: m[8], Args: argsOf[m[1]],
		})
	}
	return procs, bad
}
