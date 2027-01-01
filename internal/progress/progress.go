package progress

import (
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// Tracker displays a progress bar when stdout is a TTY, line-by-line otherwise
type Tracker struct {
	mu      sync.Mutex
	out     io.Writer
	total   int
	done    int
	failed  int
	running []collector // in the order in which they were started
	isTTY   bool
	width   func() int
}

type collector struct{ id, name string }

// NewTracker creates a progress tracker
func NewTracker(out io.Writer, total int) *Tracker {
	t := &Tracker{out: out, total: total}
	if f, ok := out.(*os.File); ok {
		t.width = func() int {
			if size, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ); err == nil {
				return int(size.Col)
			}
			return -1
		}
		t.isTTY = t.width() >= 0
	}
	return t
}

// Start shows a collector as running.
func (t *Tracker) Start(id, name string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.running = append(t.running, collector{id, name})
	if t.isTTY {
		t.render()
	} else {
		fmt.Fprintf(t.out, "  [*] Running: %s\n", name)
	}
}

// Done marks a collector as finished. status is the one of
// models.CollectionResult; the caller prints the reasons.
func (t *Tracker) Done(id string, count int, status string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.done++
	t.running = slices.DeleteFunc(t.running, func(c collector) bool { return c.id == id })
	sign := "+"
	if status == "incomplete" || status == "failed" {
		t.failed++
		sign = "!"
	}
	if t.isTTY {
		t.render()
		return
	}
	note := ""
	if status != "ok" {
		note = " (" + status + ")"
	}
	fmt.Fprintf(t.out, "  [%s] %s: %d artifacts%s\n", sign, id, count, note)
}

// Finish clears the progress line (TTY mode)
func (t *Tracker) Finish() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.isTTY {
		fmt.Fprint(t.out, "\r\033[K")
	}
}

func (t *Tracker) render() {
	if t.total == 0 {
		return
	}
	const barWidth = 30
	bar := strings.Repeat("=", min(t.done*barWidth/t.total, barWidth))
	if len(bar) < barWidth {
		bar += ">"
	}
	line := fmt.Sprintf("  [%-*s] %d/%d", barWidth, bar, t.done, t.total)
	if t.failed > 0 {
		line += fmt.Sprintf(" | %d incomplete", t.failed)
	}
	if n := len(t.running); n > 0 {
		line += " | Running: " + t.running[n-1].name
	}
	width := t.width()
	if width <= 0 {
		width = 80
	}
	// A line that wraps cannot be overwritten.
	if r := []rune(line); len(r) >= width {
		line = string(r[:width-1])
	}
	fmt.Fprint(t.out, "\r\033[K"+line)
}
