package collectors

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/plonxyz/triagectl/internal/models"
	"github.com/plonxyz/triagectl/internal/syscmd"
)

// Since macOS 27, no other program can read the database with the
// permissions of a user. What is left is "tccutil list", and that only
// on a Mac that is managed (MDM). It knows neither times nor reasons.

// tccutil asks the program of that name.
type tccutil struct {
	session func(context.Context) bool // is the user logged in at the screen?
	ask     func(ctx context.Context, args ...string) (syscmd.Result, error)
}

// Tests replace these two.
var (
	tccTool    = realTCCTool
	macOSMajor = func() int {
		v, _ := unix.Sysctl("kern.osproductversion")
		n, _ := strconv.Atoi(strings.Split(v, ".")[0])
		return n
	}
)

// realTCCTool asks for the owner of a home directory.
func realTCCTool(home string) (tccutil, error) {
	info, err := os.Stat(home)
	if err != nil {
		// Not wrapped: a missing home is not missing evidence.
		return tccutil{}, fmt.Errorf("the permissions that the user granted are missing: %v", err)
	}
	uid := int(info.Sys().(*syscall.Stat_t).Uid)
	// HOME can point to a copy or an image. Its owner only has the same
	// number as somebody on this Mac.
	var real os.FileInfo
	u, err := user.LookupId(strconv.Itoa(uid))
	if err == nil {
		real, err = os.Stat(u.HomeDir)
	}
	if err != nil || !os.SameFile(info, real) {
		return tccutil{}, models.Notice("permissions that the user granted under macOS 27 or later are missing: " +
			"tccutil only knows the accounts of this Mac, and " + home + " is not the home directory of one")
	}
	return tccutil{
		func(ctx context.Context) bool { return inSession(ctx, os.Geteuid(), uid) },
		func(ctx context.Context, args ...string) (syscmd.Result, error) {
			cmd := tccutilCommand(os.Geteuid(), uid, args...)
			return syscmd.Run(ctx, cmd[0], cmd[1:]...)
		},
	}, nil
}

// inSession reports whether tccutilCommand reaches the session of the
// user at the screen. A login over SSH has another one.
func inSession(ctx context.Context, euid, uid int) bool {
	if euid == uid {
		r, err := syscmd.Run(ctx, "launchctl", "managername")
		return err == nil && strings.TrimSpace(string(r.Stdout)) == "Aqua"
	}
	_, err := syscmd.Run(ctx, "launchctl", "print", "gui/"+strconv.Itoa(uid))
	return err == nil
}

// tccutilCommand makes root ask in the session of the user. Elsewhere,
// tccutil only knows the permissions of the whole system.
func tccutilCommand(euid, uid int, args ...string) []string {
	cmd := append([]string{"/usr/bin/tccutil"}, args...)
	if euid == uid {
		return cmd
	}
	id := strconv.Itoa(uid)
	return append([]string{"/bin/launchctl", "asuser", id, "/usr/bin/sudo", "-n", "-u", "#" + id, "--"}, cmd...)
}

// fromTCCUtil returns the permissions that are not in known. tccutil
// mixes those of the user, of the system and of MDM profiles.
func (c *TCCCollector) fromTCCUtil(ctx context.Context, home string, known []models.Artifact) ([]models.Artifact, error) {
	tool, err := tccTool(home)
	if err != nil {
		return nil, err
	}
	list, err := tool.ask(ctx, "list")
	if err != nil {
		if strings.Contains(list.Stderr, "tccutil reset") && !strings.Contains(list.Stderr, "tccutil list") {
			return nil, models.Notice("the permissions that the user granted (camera, microphone, contacts, folders and others) are missing: " +
				"since macOS 27, no other program can read them, not even with Full Disk Access, and tccutil only lists them on a managed Mac (MDM). " +
				"They are shown in System Settings > Privacy & Security")
		}
		return nil, fmt.Errorf("the permissions that the user granted are missing: %w", err)
	}
	var p problems
	if !tool.session(ctx) {
		p.add(errors.New("the permissions that the user granted are missing: tccutil only knows them in the session of a user who is logged in at the screen"))
	}

	failed := 0
	var first error
	// try is ask, but 1 and 2 are answers as long as there is no text.
	try := func(args ...string) string {
		r, err := tool.ask(ctx, args...)
		if err != nil && ctx.Err() == nil && (r.Code < 1 || r.Code > 2 || r.Stderr != "") {
			if failed++; first == nil {
				first = err
			}
		}
		return string(r.Stdout)
	}

	// First, which programs have an entry?
	const prefix = "kTCCService" // tccutil leaves it out
	full := map[string]string{}
	var clients []string
	services := map[string][]string{} // of a client
	for _, name := range strings.Fields(string(list.Stdout)) {
		if ctx.Err() != nil {
			break
		}
		service := strings.TrimPrefix(name, prefix)
		full[service] = prefix + service
		for client := range strings.Lines(try("list", "-s", name)) {
			client = strings.TrimSuffix(client, "\n")
			if client == "" || slices.Contains(services[client], service) {
				continue // AppleEvents names a program once per target
			}
			if services[client] == nil {
				clients = append(clients, client)
			}
			services[client] = append(services[client], service)
		}
	}

	// Then, what was decided? Asked for a program and a service at once,
	// tccutil says "denied" even if it finds no entry.
	type entry struct{ service, client, decision string }
	seen := map[entry]bool{}
	for _, a := range known {
		e := entry{fmt.Sprint(a.Data["service"]), fmt.Sprint(a.Data["client"]), ""}
		seen[e] = true
		e.decision = fmt.Sprint(a.Data["decision"])
		seen[e] = true
	}
	var arts []models.Artifact
	odd := 0
	for _, client := range clients {
		if ctx.Err() != nil {
			break
		}
		decisions, bad := parseTCCUtil(try("list", "-b", client))
		if ctx.Err() != nil && len(decisions) == 0 {
			break
		}
		odd += bad
		for _, service := range services[client] {
			// No answer, for example because the program was deleted.
			if decisions[service] == nil && !seen[entry{full[service], client, ""}] {
				decisions[service] = []string{"unknown"}
			}
		}
		for _, service := range slices.Sorted(maps.Keys(decisions)) {
			name := service
			if full[service] != "" {
				name = full[service]
			}
			for _, decision := range decisions[service] {
				if seen[entry{name, client, decision}] {
					continue
				}
				arts = append(arts, artifact(c, "tcc_permission", "tccutil list", nil, map[string]interface{}{
					"database_type": "tccutil", "service": name, "client": client, "decision": decision,
				}))
			}
		}
	}

	p.notUnderstood("tccutil", odd)
	switch {
	case ctx.Err() != nil:
		p.add(fmt.Errorf("tccutil: stopped after %d permissions: %w", len(arts), ctx.Err()))
	case failed > 0:
		p.add(fmt.Errorf("tccutil: %d questions failed, the first: %w", failed, first))
	case len(arts) == 0 && p.err() == nil:
		p.add(models.Notice("tccutil names no permission that the user granted"))
	}
	return arts, p.err()
}

// parseTCCUtil reads "tccutil list -b": the services of a program, with
// the decision as the heading. It also returns the number of lines that
// it did not understand.
func parseTCCUtil(out string) (decisions map[string][]string, bad int) {
	words := map[string]string{"granted:": "allowed", "denied:": "denied", "limited:": "limited"}
	decisions = map[string][]string{}
	decision := ""
	for line := range strings.Lines(out) {
		line = strings.TrimSpace(line)
		switch {
		case line == "":
		case strings.HasSuffix(line, ":"):
			if decision = words[line]; decision == "" {
				bad++
			}
		case decision == "":
			bad++
		case !slices.Contains(decisions[line], decision):
			decisions[line] = append(decisions[line], decision)
		}
	}
	return decisions, bad
}
