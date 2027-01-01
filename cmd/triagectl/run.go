package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/plonxyz/triagectl/internal/analysis"
	"github.com/plonxyz/triagectl/internal/collectors"
	"github.com/plonxyz/triagectl/internal/models"
	"github.com/plonxyz/triagectl/internal/output"
	"github.com/plonxyz/triagectl/internal/progress"
	"github.com/plonxyz/triagectl/internal/report"
)

// grace is how long a collector may take to return after its timeout.
var grace = 3 * time.Second

// run collects, analyses and writes everything. It returns the exit code.
func run(ctx context.Context, opt *options, stdout, stderr io.Writer) int {
	printBanner(stdout)
	fail := func(what string, err error) int {
		for _, l := range strings.Split(err.Error(), "\n") {
			fmt.Fprintf(stderr, "Error %s: %s\n", what, printable(l))
		}
		return exitError
	}
	hostname, _ := os.Hostname()
	hostname = strings.ReplaceAll(hostname, "/", "_")
	dir, err := output.CreateDir(opt.output, hostname+"-"+time.Now().Format("20060102-150405"))
	if err != nil {
		return fail("creating output directory", err)
	}
	defer dir.Close()
	fmt.Fprintf(stdout, "Output directory: %s\n\n", printable(dir.Path))
	db, err := output.NewSQLiteWriter(dir, "artifacts.db")
	if err != nil {
		return fail("creating the database", err)
	}

	// Each result is written as soon as it is there. If triagectl is
	// killed, everything up to that point is in the database.
	var writeErrs []error
	var artifacts []models.Artifact
	var results []models.CollectionResult
	fmt.Fprint(stdout, "Starting artifact collection...\n\n")
	tracker := progress.NewTracker(stdout, len(opt.active))
	start := time.Now()
	collectAll(ctx, opt, tracker.Start, func(r models.CollectionResult) {
		stored := len(r.Artifacts)
		if err := db.WriteMany(r.Artifacts); err != nil {
			writeErrs = append(writeErrs, fmt.Errorf("writing %s: %w", r.CollectorID, err))
			r.Error = errors.Join(r.Error, fmt.Errorf("%d artifacts are not in the database: %w", stored, err))
			stored = 0
		}
		if err := db.WriteRun(r, stored); err != nil {
			writeErrs = append(writeErrs, err)
		}
		results = append(results, r)
		artifacts = append(artifacts, r.Artifacts...)
		tracker.Done(r.CollectorID, len(r.Artifacts), r.Status())
	})
	tracker.Finish()
	duration := time.Since(start)

	fmt.Fprintln(stdout, "\nRunning analysis...")
	artifacts = analysis.RunAll(artifacts)
	if err := db.UpdateScores(artifacts); err != nil {
		writeErrs = append(writeErrs, fmt.Errorf("writing risk scores: %w", err))
	}
	findings := 0
	for _, a := range artifacts {
		if a.RiskScore >= 40 {
			findings++
		}
	}
	fmt.Fprintf(stdout, "  Analysis complete: %d findings detected\n", findings)

	files := []string{"SQLite:   " + filepath.Join(dir.Path, "artifacts.db")}
	for _, f := range []struct {
		enabled     bool
		label, name string
		write       func(io.Writer) error
	}{
		{opt.csv, "CSV:      ", "artifacts.csv", func(w io.Writer) error { return output.WriteCSV(w, artifacts) }},
		{opt.timeline, "Timeline: ", "timeline.csv", func(w io.Writer) error { return output.WriteTimeline(w, artifacts, report.Summarize) }},
		{opt.html, "Report:   ", "report.html", func(w io.Writer) error { return report.WriteHTML(w, artifacts, results, duration) }},
	} {
		if !f.enabled {
			continue
		}
		if err := writeFile(dir, f.name, f.write); err != nil {
			writeErrs = append(writeErrs, fmt.Errorf("writing %s: %w", f.name, err))
			continue
		}
		files = append(files, f.label+filepath.Join(dir.Path, f.name))
	}

	missing := printSummary(stdout, stderr, results, len(artifacts), findings, duration)
	if err := db.PrintStats(stdout); err != nil {
		writeErrs = append(writeErrs, err)
	}
	if err := db.Close(); err != nil {
		writeErrs = append(writeErrs, err)
	}
	fmt.Fprintln(stdout, "\nOutput files:")
	for _, f := range files {
		fmt.Fprintln(stdout, "  - "+printable(f))
	}
	if uid, gid, ok := sudoUser(); ok && opt.chown {
		if err := dir.GiveTo(uid, gid); err != nil {
			writeErrs = append(writeErrs, fmt.Errorf("giving the files to user %d: %w", uid, err))
		}
	} else if opt.chown {
		fmt.Fprintln(stdout, "\n--chown has no effect: triagectl was not started with sudo.")
	} else if ok {
		fmt.Fprintln(stdout, "\nThe files belong to root, open them with sudo. With --chown, triagectl gives them to you.")
	}

	switch err := errors.Join(writeErrs...); {
	case err != nil:
		return fail("in the output, it is not complete", err)
	case ctx.Err() != nil:
		fmt.Fprintln(stdout, "\nCollection stopped early.")
		return exitInterrupted
	case missing:
		fmt.Fprintln(stdout, "\nCollection finished, but some evidence is missing (see above).")
		return exitIncomplete
	}
	fmt.Fprintln(stdout, "\nCollection complete!")
	return 0
}

// collectAll runs the collectors in parallel and calls done for each
// result, one at a time.
func collectAll(ctx context.Context, opt *options, started func(id, name string), done func(models.CollectionResult)) {
	ctx, cancel := context.WithTimeout(ctx, opt.timeout)
	defer cancel()
	slots := make(chan struct{}, opt.concurrency)
	results := make(chan models.CollectionResult)
	var wg sync.WaitGroup
	for _, c := range opt.active {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				results <- models.CollectionResult{
					CollectorID: c.ID(), StartedAt: time.Now(), Error: fmt.Errorf("not started: %w", ctx.Err()),
				}
				return
			}
			started(c.ID(), c.Name())
			results <- collectOne(ctx, c, opt.collectorTimeout)
		}()
	}
	go func() {
		wg.Wait()
		close(results)
	}()
	for r := range results {
		done(r)
	}
}

// collectOne returns even if the collector does not.
func collectOne(ctx context.Context, c collectors.Collector, timeout time.Duration) models.CollectionResult {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	finished := make(chan models.CollectionResult, 1)
	go func() {
		r := models.CollectionResult{CollectorID: c.ID(), StartedAt: start}
		defer func() {
			if p := recover(); p != nil {
				r.Error = fmt.Errorf("internal error: %v", p)
			}
			r.Duration = time.Since(start)
			finished <- r
		}()
		r.Artifacts, r.Error = c.Collect(ctx)
	}()
	select {
	case r := <-finished:
		return r
	case <-ctx.Done():
	}
	select {
	case r := <-finished:
		return r
	case <-time.After(grace):
		return models.CollectionResult{
			CollectorID: c.ID(), StartedAt: start, Duration: time.Since(start),
			Error: fmt.Errorf("gave up, the collector does not react: %w", ctx.Err()),
		}
	}
}

func incomplete(r models.CollectionResult) bool {
	s := r.Status()
	return s == "incomplete" || s == "failed"
}

func writeFile(dir *output.Dir, name string, write func(io.Writer) error) error {
	f, err := dir.Create(name)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	return errors.Join(write(w), w.Flush(), f.Close())
}

// printSummary also prints what is missing and why. It reports whether
// a collector is incomplete.
func printSummary(stdout, stderr io.Writer, results []models.CollectionResult, total, findings int, duration time.Duration) (missing bool) {
	line := strings.Repeat("═", 39)
	fmt.Fprintf(stdout, "\n%s\nCollection Summary\n%s\n", line, line)
	failed, limited := 0, 0
	for _, r := range results {
		if incomplete(r) {
			failed++
		} else if r.Error != nil {
			limited++
		}
	}
	fmt.Fprintf(stdout, "Duration: %v\n", duration.Round(time.Millisecond))
	fmt.Fprintf(stdout, "Total Artifacts: %d\n", total)
	fmt.Fprintf(stdout, "Complete Collectors: %d\n", len(results)-failed-limited)
	fmt.Fprintf(stdout, "Limited Collectors: %d (see [i])\n", limited)
	fmt.Fprintf(stdout, "Incomplete Collectors: %d\n", failed)
	if findings > 0 {
		fmt.Fprintf(stdout, "Findings (risk >= medium): %d\n", findings)
	}
	for _, r := range results {
		if r.Error == nil {
			continue
		}
		out, sign := stdout, "i"
		if incomplete(r) {
			out, sign = stderr, "!"
		}
		for _, l := range strings.Split(r.Error.Error(), "\n") {
			fmt.Fprintf(out, "  [%s] %s: %s\n", sign, r.CollectorID, printable(l))
		}
	}
	return failed > 0
}

// sudoUser returns who ran sudo.
func sudoUser() (uid, gid int, ok bool) {
	uid, err1 := strconv.Atoi(os.Getenv("SUDO_UID"))
	gid, err2 := strconv.Atoi(os.Getenv("SUDO_GID"))
	return uid, gid, os.Geteuid() == 0 && err1 == nil && err2 == nil && uid > 0
}

// printable escapes characters that control a terminal or hide text.
// Messages contain names that the person under investigation chose.
func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			b.WriteString(strings.Trim(strconv.QuoteRune(r), "'"))
		}
	}
	return b.String()
}

func printBanner(out io.Writer) {
	banner := "triagectl v" + strings.TrimPrefix(version, "v")
	const width = 39
	left := max((width-len(banner))/2, 0)
	right := max(width-len(banner)-left, 0)
	fmt.Fprintln(out, "╔"+strings.Repeat("═", width)+"╗")
	fmt.Fprintln(out, "║"+strings.Repeat(" ", left)+banner+strings.Repeat(" ", right)+"║")
	fmt.Fprintln(out, "╚"+strings.Repeat("═", width)+"╝")
	fmt.Fprintln(out)
}
