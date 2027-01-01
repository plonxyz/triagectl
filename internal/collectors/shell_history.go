package collectors

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/plonxyz/triagectl/internal/evidence"
	"github.com/plonxyz/triagectl/internal/models"
)

type ShellHistoryCollector struct{}

func (c *ShellHistoryCollector) ID() string   { return "shell_history" }
func (c *ShellHistoryCollector) Name() string { return "Shell History" }
func (c *ShellHistoryCollector) Description() string {
	return "Collects bash and zsh command history"
}
func (c *ShellHistoryCollector) RequiresRoot() bool { return false }

func (c *ShellHistoryCollector) Collect(ctx context.Context) ([]models.Artifact, error) {
	home, err := userHome()
	if err != nil {
		return nil, err
	}
	var p problems
	q := newQuota()
	bash, _, err := c.read(ctx, q, filepath.Join(home, ".bash_history"), "bash_history", parseBash, nil)
	p.add(err)
	zsh, known, err := c.read(ctx, q, filepath.Join(home, ".zsh_history"), "zsh_history", parseZsh, nil)
	p.add(err)
	arts := append(bash, zsh...)

	// Terminal.app keeps a history per window and merges it into
	// .zsh_history later. Only commands that are not there are added,
	// for example because somebody cleaned up .zsh_history.
	sessions := p.folder(filepath.Join(home, ".zsh_sessions"))
	for _, name := range p.untilTimeout(ctx, sessions, func(name string) bool { return strings.Contains(name, ".history") }) {
		extra, _, err := c.read(ctx, q, filepath.Join(sessions.path, name), "zsh_history", parseZsh, known)
		p.add(err)
		arts = append(arts, extra...)
	}
	return arts, p.err()
}

type command struct {
	line int
	text string
	when int64 // Unix time, 0 if the shell did not record it
}

func (c *ShellHistoryCollector) read(ctx context.Context, q *quota, path, typ string, parse func(context.Context, []byte) ([]command, int), skip map[string]bool) ([]models.Artifact, map[string]bool, error) {
	f, err := evidence.ReadTail(path, maxTextFile)
	if err != nil {
		return nil, nil, err
	}
	if f.Truncated {
		err = fmt.Errorf("%s has %d bytes; only the last %d were read", path, f.Size, maxTextFile)
	}
	cmds, total := parse(ctx, f.Data)
	err = errors.Join(err, ctx.Err())
	// The newest commands are at the end.
	mine, first := q.source(), len(cmds)
	for first > 0 && mine.take(int64(len(cmds[first-1].text))) {
		first--
		q.take(int64(len(cmds[first].text)))
	}
	if cmds = cmds[first:]; len(cmds) < total {
		err = errors.Join(err, fmt.Errorf("%s has %d commands; only the newest %d were kept", path, total, len(cmds)))
	}
	var arts []models.Artifact
	seen := map[string]bool{}
	for _, cmd := range cmds {
		if skip[cmd.text] {
			continue
		}
		seen[cmd.text] = true
		data := map[string]interface{}{"command": cmd.text, "line_number": cmd.line}
		if f.LinkTarget != "" {
			data["symlink_target"] = f.LinkTarget
		}
		a := artifact(c, typ, path, nil, data)
		if cmd.when > 0 {
			t := time.Unix(cmd.when, 0).UTC()
			a.EventTime = &t
			data["executed_at"] = utc(t)
		}
		arts = append(arts, a)
	}
	return arts, seen, err
}

var bashTime = regexp.MustCompile(`^#(\d{9,11})$`)

// parseBash reads .bash_history. With HISTTIMEFORMAT set, bash writes a
// line "#<Unix time>" before each command. Like parseZsh, it returns the
// newest commands and the number of all.
func parseBash(ctx context.Context, content []byte) ([]command, int) {
	var cmds newest
	var when int64
	n := 0
	for line := range strings.SplitSeq(string(content), "\n") {
		if n++; n%10000 == 0 && ctx.Err() != nil {
			break
		}
		if m := bashTime.FindStringSubmatch(line); m != nil {
			when, _ = strconv.ParseInt(m[1], 10, 64)
			continue
		}
		if line != "" {
			cmds.add(command{n, line, when})
			when = 0
		}
	}
	return cmds.list()
}

var zshTime = regexp.MustCompile(`^: (\d+):\d+;`)

// parseZsh reads .zsh_history. A command with several lines has a
// backslash before each line break, and with EXTENDED_HISTORY each
// entry starts with ": <Unix time>:<seconds>;".
func parseZsh(ctx context.Context, content []byte) ([]command, int) {
	var cmds newest
	text := string(unmetafy(content))
	for n, more := 1, true; more; n++ {
		if n%10000 == 0 && ctx.Err() != nil {
			break
		}
		var line string
		line, text, more = strings.Cut(text, "\n")
		cmd := command{line: n}
		var parts strings.Builder
		for more && strings.HasSuffix(line, `\`) {
			parts.WriteString(strings.TrimSuffix(line, `\`) + "\n")
			line, text, more = strings.Cut(text, "\n")
			n++
		}
		cmd.text = parts.String() + line
		if m := zshTime.FindStringSubmatch(cmd.text); m != nil {
			cmd.when, _ = strconv.ParseInt(m[1], 10, 64)
			cmd.text = cmd.text[len(m[0]):]
		}
		if cmd.text != "" {
			cmds.add(cmd)
		}
	}
	return cmds.list()
}

// newest keeps the last maxRows commands.
type newest struct {
	cmds  []command
	total int
}

func (l *newest) add(c command) {
	if l.total++; len(l.cmds) >= 2*maxRows {
		l.cmds = append(l.cmds[:0], l.cmds[len(l.cmds)-maxRows:]...)
	}
	l.cmds = append(l.cmds, c)
}

func (l *newest) list() ([]command, int) {
	return l.cmds[max(0, len(l.cmds)-maxRows):], l.total
}

// unmetafy undoes the encoding of zsh, which writes some bytes as 0x83
// followed by the byte XOR 0x20.
func unmetafy(b []byte) []byte {
	if bytes.IndexByte(b, 0x83) < 0 {
		return b
	}
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] == 0x83 && i+1 < len(b) {
			i++
			out = append(out, b[i]^0x20)
		} else {
			out = append(out, b[i])
		}
	}
	return out
}
