package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/plonxyz/triagectl/internal/analysis"
	"github.com/plonxyz/triagectl/internal/collectors"
	"github.com/plonxyz/triagectl/internal/evidence"
	"github.com/plonxyz/triagectl/internal/syscmd"
)

// version is set by the release build with -X main.version.
var version = "0.2.1"

const (
	exitError       = 1   // nothing collected or the output cannot be written
	exitUsage       = 2   // wrong arguments
	exitIncomplete  = 3   // at least one collector could not get everything
	exitInterrupted = 130 // stopped by a signal; what was there is saved
)

func main() {
	opt, err := parseArgs(os.Args[1:], os.Stderr)
	switch {
	case errors.Is(err, flag.ErrHelp):
		os.Exit(0)
	case err != nil:
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(exitUsage)
	case opt.version:
		fmt.Printf("triagectl v%s\n", strings.TrimPrefix(version, "v"))
		return
	case opt.list:
		printCollectors(os.Stdout)
		return
	}
	if opt.iocFile != "" {
		matcher, err := analysis.NewIOCMatcher(opt.iocFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error loading IOC file: %v\n", err)
			os.Exit(exitError)
		}
		analysis.RegisterAnalyzer(matcher)
	}
	collectors.SealEnvironment(syscmd.SystemPath)

	ctx, cancel := context.WithCancel(context.Background())
	// Without this, the end of a pipe ("| tee", "| head") would end
	// triagectl in the middle of the collection.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
	stop, hangup := make(chan os.Signal, 2), make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM)
	// nohup and "&" in a script ignore a signal on purpose.
	if !signal.Ignored(syscall.SIGINT) {
		signal.Notify(stop, syscall.SIGINT)
	}
	if !signal.Ignored(syscall.SIGHUP) {
		signal.Notify(hangup, syscall.SIGHUP)
	}
	go func() {
		// A shell that ends can send SIGHUP more than once, so that
		// never counts as the wish to quit at once.
		select {
		case <-hangup:
		case <-stop:
		}
		cancel()
		// Nobody may be reading the output. That must not block the
		// second signal.
		go fmt.Fprintln(os.Stderr, "\nStopping. What has been collected is being saved; press Ctrl-C again to quit at once.")
		<-stop
		evidence.RemoveCopies()
		os.Exit(exitInterrupted)
	}()
	code := run(ctx, opt, os.Stdout, os.Stderr)
	evidence.RemoveCopies()
	os.Exit(code)
}

type options struct {
	output                    string
	list, version             bool
	timeout, collectorTimeout time.Duration
	concurrency               int
	csv, html, timeline       bool
	chown                     bool
	iocFile                   string
	active                    []collectors.Collector
}

func parseArgs(args []string, out io.Writer) (*options, error) {
	opt := &options{}
	var filter string
	var timeout, collectorTimeout int
	fs := flag.NewFlagSet("triagectl", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.StringVar(&opt.output, "output", "./triagectl-output", "Output directory for collected artifacts")
	fs.BoolVar(&opt.list, "list", false, "List available collectors and exit")
	fs.BoolVar(&opt.version, "version", false, "Show version and exit")
	fs.IntVar(&timeout, "timeout", 300, "Global timeout in seconds for collection")
	fs.StringVar(&filter, "collectors", "", "Comma-separated collector IDs to run (default: all)")
	fs.IntVar(&collectorTimeout, "collector-timeout", 60, "Per-collector timeout in seconds")
	fs.IntVar(&opt.concurrency, "concurrency", 4, "Maximum number of collectors to run concurrently")
	fs.BoolVar(&opt.csv, "csv", false, "Enable CSV output")
	fs.BoolVar(&opt.html, "html", false, "Generate HTML report")
	fs.BoolVar(&opt.timeline, "timeline", false, "Generate timeline.csv (Timesketch format)")
	fs.BoolVar(&opt.chown, "chown", false, "After sudo, give the output files to the user who ran sudo")
	fs.StringVar(&opt.iocFile, "ioc-file", "", "Path to IOC file (one indicator per line)")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	filtered := false
	fs.Visit(func(f *flag.Flag) { filtered = filtered || f.Name == "collectors" })

	// Everything after an argument without a dash would be ignored.
	if fs.NArg() > 0 {
		return nil, fmt.Errorf("unexpected argument %q; use --collectors to select collectors", fs.Arg(0))
	}
	const maxTimeout = 30 * 24 * 60 * 60 // 30 days; a huge number would overflow
	if opt.concurrency < 1 || timeout < 1 || collectorTimeout < 1 {
		return nil, errors.New("--concurrency, --timeout and --collector-timeout must be at least 1")
	}
	if timeout > maxTimeout || collectorTimeout > maxTimeout {
		return nil, fmt.Errorf("--timeout and --collector-timeout can be at most %d", maxTimeout)
	}
	opt.timeout, opt.collectorTimeout = time.Duration(timeout)*time.Second, time.Duration(collectorTimeout)*time.Second
	opt.active = collectors.Registry
	if filtered {
		var err error
		if opt.active, err = selectCollectors(filter); err != nil {
			return nil, err
		}
	}
	return opt, nil
}

// selectCollectors refuses unknown IDs. Running something else than
// what was asked for can go beyond what the examiner is allowed to
// collect.
func selectCollectors(filter string) ([]collectors.Collector, error) {
	wanted := map[string]bool{}
	for _, id := range strings.Split(filter, ",") {
		if id = strings.TrimSpace(id); id != "" {
			wanted[id] = true
		}
	}
	if len(wanted) == 0 {
		return nil, errors.New("--collectors is empty; see --list")
	}
	var active []collectors.Collector
	for _, c := range collectors.Registry {
		if wanted[c.ID()] {
			active = append(active, c)
			delete(wanted, c.ID())
		}
	}
	for id := range wanted {
		return nil, fmt.Errorf("unknown collector %q; see --list", id)
	}
	return active, nil
}

func printCollectors(out io.Writer) {
	fmt.Fprintln(out, "Available Collectors:")
	fmt.Fprintln(out, "====================")
	for _, c := range collectors.Registry {
		root := ""
		if c.RequiresRoot() {
			root = " [REQUIRES ROOT]"
		}
		fmt.Fprintf(out, "  %-25s - %s%s\n", c.ID(), c.Description(), root)
	}
	fmt.Fprintf(out, "\nTotal: %d collectors\n", len(collectors.Registry))
}
