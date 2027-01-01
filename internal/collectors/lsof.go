package collectors

import (
	"context"
	"net"
	"regexp"
	"strconv"
	"strings"

	"github.com/plonxyz/triagectl/internal/syscmd"
)

// connection is one network socket of a process.
type connection struct {
	PID                   int32
	Command, User         string
	FD, Access, Device    string // the same device means the same socket
	Family, Proto         string
	Name                  string // both addresses as lsof prints them
	LocalAddr, RemoteAddr string
	LocalPort, RemotePort uint32
	State                 string
}

// listConnections returns the sockets of all processes that this user
// may see; root sees all of them.
func listConnections(ctx context.Context) ([]connection, error) {
	r, err := syscmd.Run(ctx, "lsof", "-nP", "-i", "+c", "0", "-F", "pcLfadPtnT")
	conns := parseLsof(string(r.Stdout))
	// lsof exits with 1 if there was anything it could not look at.
	if r.Code == 1 && len(conns) > 0 && ctx.Err() == nil {
		err = nil
	}
	return conns, err
}

// parseLsof reads the output of lsof -F: one field per line, the first
// character names the field.
func parseLsof(out string) []connection {
	var conns []connection
	var proc connection
	var cur *connection
	for _, line := range strings.Split(out, "\n") {
		if line == "" {
			continue
		}
		v := line[1:]
		switch line[0] {
		case 'p':
			pid, _ := strconv.ParseInt(v, 10, 32)
			proc, cur = connection{PID: int32(pid)}, nil
		case 'c':
			proc.Command = unescape(v)
		case 'L':
			proc.User = unescape(v)
		case 'f':
			conns = append(conns, proc)
			cur = &conns[len(conns)-1]
			cur.FD = v
		}
		if cur == nil {
			continue
		}
		switch line[0] {
		case 'a':
			cur.Access = strings.TrimSpace(v)
		case 'd':
			cur.Device = v
		case 't':
			cur.Family = v
		case 'P':
			cur.Proto = v
		case 'T':
			if state, ok := strings.CutPrefix(v, "ST="); ok {
				cur.State = state
			}
		case 'n':
			cur.Name = v
			local, remote, _ := strings.Cut(v, "->")
			cur.LocalAddr, cur.LocalPort = splitAddr(local)
			cur.RemoteAddr, cur.RemotePort = splitAddr(remote)
		}
	}
	return conns
}

func splitAddr(s string) (string, uint32) {
	host, port, err := net.SplitHostPort(s)
	if err != nil {
		return s, 0
	}
	n, _ := strconv.ParseUint(port, 10, 16) // "*" becomes 0
	return host, uint32(n)
}

var escaped = regexp.MustCompile(`\\x[0-9a-f]{2}`)

func unescape(s string) string {
	return escaped.ReplaceAllStringFunc(s, func(m string) string {
		n, _ := strconv.ParseUint(m[2:], 16, 8)
		return string([]byte{byte(n)})
	})
}
