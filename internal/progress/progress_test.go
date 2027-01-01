package progress

import (
	"bytes"
	"strings"
	"testing"
)

// screen replays output on a terminal with one line.
func screen(out string) string {
	var line []rune
	col := 0
	r := []rune(out)
	for i := 0; i < len(r); i++ {
		switch {
		case r[i] == '\r':
			col = 0
		case strings.HasPrefix(string(r[i:min(i+3, len(r))]), "\x1b[K"):
			line = line[:min(col, len(line))]
			i += 2
		default:
			for len(line) <= col {
				line = append(line, ' ')
			}
			line[col] = r[i]
			col++
		}
	}
	return string(line)
}

func TestProgressLine(t *testing.T) {
	var out bytes.Buffer
	tr := NewTracker(&out, 11)
	tr.isTTY, tr.width = true, func() int { return 80 }
	tr.Start("gatekeeper", "Gatekeeper/SIP and a very long name that goes on")
	tr.Start("arp_cache", "ARP Cache")
	tr.Done("gatekeeper", 1, "failed")
	line := screen(out.String())
	if !strings.HasSuffix(line, "1/11 | 1 incomplete | Running: ARP Cache") {
		t.Errorf("the line is %q", line)
	}
	tr.Start("extensions", "System/Kernel Extensions Ü"+strings.Repeat("ü", 100))
	if n := len([]rune(screen(out.String()))); n >= 80 {
		t.Errorf("the line has %d columns and wraps", n)
	}
	tr.Done("arp_cache", 1, "ok")
	if line := screen(out.String()); strings.Contains(line, "ARP") {
		t.Errorf("a finished collector is shown as running: %q", line)
	}
}
