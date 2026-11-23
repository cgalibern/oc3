// Command oc3-bmc reads the inventory of the servers from their management
// controllers (HPE iLO, Dell iDRAC) by Redfish, and completes the properties
// of their nodes in the oc3 collector through its REST API. It is optional and
// independent of the collector: see bmc/README.md.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/opensvc/oc3/bmc"
)

const usage = `usage: oc3-bmc <command> [flags]

commands:
  poll       read the BMC the collector assigns to this poller, send their inventories
  sync       standalone: read the BMCs of the configuration and complete their nodes
  inventory  print what a BMC tells of its server, without the collector
  health     print the health of the components of a server, without the collector
  events     print the entries of the logs of events of a server (IML, SEL), without the collector

oc3-bmc <command> -h for the flags of a command.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "poll":
		err = runPoll(ctx, os.Args[2:])
	case "sync":
		err = runSync(ctx, os.Args[2:])
	case "inventory":
		err = runInventory(ctx, os.Args[2:])
	case "health":
		err = runHealth(ctx, os.Args[2:])
	case "events":
		err = runEvents(ctx, os.Args[2:])
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "oc3-bmc:", err)
		os.Exit(1)
	}
}

// buildVersion is the version the build sets (-ldflags "-X
// main.buildVersion=..."), as the collector image does: a build without
// the git history has no revision to read otherwise.
var buildVersion string

// version is the version of oc3-bmc the poller tells the collector.
func version() string {
	if buildVersion != "" {
		return "oc3-bmc " + buildVersion
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 7 {
				return "oc3-bmc " + s.Value[:7]
			}
		}
	}
	return "oc3-bmc"
}

func runPoll(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("poll", flag.ExitOnError)
	config := fs.String("config", "/etc/oc3-bmc/poller.yaml", "configuration file")
	every := fs.Duration("every", time.Minute, "poll again at this interval, until stopped (0: once)")
	_ = fs.Parse(args)
	cfg, err := bmc.LoadPollerConfig(*config)
	if err != nil {
		return err
	}
	p, err := bmc.NewPoller(cfg, version())
	if err != nil {
		return err
	}
	for {
		results, err := p.Poll(ctx)
		switch {
		case err != nil:
			fmt.Fprintf(os.Stderr, "%s poll: %s\n", time.Now().Format(time.RFC3339), err)
		case len(results) > 0:
			for _, r := range results {
				what := "read"
				switch {
				case r.Err != nil:
					what = r.Kind + ": " + r.Err.Error()
				case r.HealthErr != nil:
					what = "read, but not the health: " + r.HealthErr.Error()
				case r.EventsErr != nil:
					what = "read, but not the events: " + r.EventsErr.Error()
				case r.Discovery != "":
					what = r.Discovery
				}
				fmt.Printf("%s %s %s\n", time.Now().Format(time.RFC3339), r.Task.Address, what)
			}
		}
		if *every <= 0 {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(*every):
		}
	}
}

func runSync(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("sync", flag.ExitOnError)
	config := fs.String("config", "/etc/oc3-bmc/config.yaml", "configuration file")
	dryRun := fs.Bool("dry-run", false, "print the changes without applying them")
	every := fs.Duration("every", 0, "sync again at this interval, until stopped (0: once)")
	_ = fs.Parse(args)
	cfg, err := bmc.LoadConfig(*config)
	if err != nil {
		return err
	}
	s, err := bmc.NewSyncer(cfg)
	if err != nil {
		return err
	}
	for {
		failed := report(os.Stdout, s.Sync(ctx, *dryRun), *dryRun)
		if *every <= 0 {
			if failed > 0 {
				return fmt.Errorf("%d BMC failed", failed)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(*every):
		}
	}
}

// report prints the results and returns the count of the BMC failed.
func report(w io.Writer, results []bmc.Result, dryRun bool) (failed int) {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "%s\tBMC\tNODE\tMATCHED BY\tCHANGES\n", time.Now().Format(time.RFC3339))
	for _, r := range results {
		var what string
		switch {
		case r.Err != nil:
			failed++
			what = "ERROR " + r.Err.Error()
		case len(r.Changes) == 0:
			what = "none"
		default:
			l := make([]string, len(r.Changes))
			for i, c := range r.Changes {
				l[i] = fmt.Sprintf("%s %q→%q", c.Field, c.From, c.To)
			}
			what = strings.Join(l, ", ")
			if dryRun {
				what = "(dry run) " + what
			}
		}
		fmt.Fprintf(tw, "\t%s\t%s\t%s\t%s\n", r.Address, r.Nodename, r.By, what)
	}
	_ = tw.Flush()
	return failed
}

// directClient returns the client of the BMC the flags of a command name,
// read without the collector.
func directClient(name string, args []string, extra ...func(*flag.FlagSet)) (*bmc.RedfishClient, error) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	for _, f := range extra {
		f(fs)
	}
	user := fs.String("user", "", "BMC user")
	passwordFile := fs.String("password-file", "", "file holding the BMC password")
	insecure := fs.Bool("insecure", false, "accept a certificate not signed by a known authority")
	timeout := fs.Duration("timeout", 30*time.Second, "timeout of each request")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		return nil, fmt.Errorf("usage: oc3-bmc %s [flags] <address>", name)
	}
	var password string
	if *passwordFile != "" {
		b, err := os.ReadFile(*passwordFile)
		if err != nil {
			return nil, err
		}
		password, _, _ = strings.Cut(string(b), "\n")
	}
	return bmc.NewRedfishClient(fs.Arg(0), *user, strings.TrimSpace(password), bmc.TLSOptions{Insecure: *insecure}, *timeout)
}

func runHealth(ctx context.Context, args []string) error {
	c, err := directClient("health", args)
	if err != nil {
		return err
	}
	if err := c.Login(ctx); err != nil {
		return err
	}
	defer c.Logout(ctx)
	h, err := bmc.CollectHealth(ctx, c)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "rollup\t%s\n\nHEALTH\tKIND\tNAME\tPATH\n", h.Rollup)
	for _, cp := range h.Components {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", cp.Health, cp.Kind, cp.Name, cp.Path)
	}
	return tw.Flush()
}

func runEvents(ctx context.Context, args []string) error {
	var days *int
	c, err := directClient("events", args, func(fs *flag.FlagSet) {
		days = fs.Int("days", 30, "the entries of the last days")
	})
	if err != nil {
		return err
	}
	if err := c.Login(ctx); err != nil {
		return err
	}
	defer c.Logout(ctx)
	events, err := bmc.CollectEvents(ctx, c, nil, time.Now().AddDate(0, 0, -*days))
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "CREATED\tLOG\tID\tSEVERITY\tMESSAGE ID\tMESSAGE\n")
	for _, e := range events {
		msg := e.Message
		if e.Repaired {
			msg += " (repaired)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", e.Created.Local().Format(time.RFC3339), e.Log, e.EntryID, e.Severity, e.MessageID, msg)
	}
	return tw.Flush()
}

func runInventory(ctx context.Context, args []string) error {
	c, err := directClient("inventory", args)
	if err != nil {
		return err
	}
	if err := c.Login(ctx); err != nil {
		return err
	}
	defer c.Logout(ctx)
	inv, err := bmc.Collect(ctx, c)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintf(tw, "serials\t%s\nhost name\t%s\n", strings.Join(inv.Serials, ", "), inv.HostName)
	for _, f := range bmc.NodeProps()[2:] {
		if v, ok := inv.Fields[f]; ok {
			fmt.Fprintf(tw, "%s\t%s\n", f, v)
		}
	}
	return tw.Flush()
}
