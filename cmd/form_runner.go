package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/spf13/cast"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"

	"github.com/opensvc/oc3/formrunner"
	"github.com/opensvc/oc3/util/version"
)

func cmdFormRunner() *cobra.Command {
	cmd := &cobra.Command{
		GroupID: GroupIDSubsystems,
		Use:     "form-runner",
		Short:   "run the scripts of the form outputs, in a sandbox",
		Long: `Run the scripts of the script outputs of the forms the servers hand by
Redis, the servers running none themselves: each as a uid of its own, with
limits, an environment and a working directory of its own. The runner needs
Redis only: give it none of the database, the files or the secrets of the
collector. It runs as root to switch to the uids of its slots: run it in a
container of its own with only the capabilities CHOWN, DAC_OVERRIDE, FOWNER,
KILL, SETUID and SETGID, and NET_ADMIN with a network, for the firewall
leaving the scripts only its egress proxy.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			return startFormRunner()
		},
	}
	cmd.AddCommand(&cobra.Command{
		Use:                "sandbox",
		Short:              "set the limits of a script and execute it (internal)",
		Hidden:             true,
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return formrunner.Helper(args)
		},
	})
	return cmd
}

// formRunnerLimits returns the limits of form_runner.limits, checked.
func formRunnerLimits() (map[string]uint64, error) {
	m := map[string]uint64{}
	for k, v := range viper.GetStringMap(sectionFormRunner + ".limits") {
		k = strings.ToLower(k)
		if !formrunner.ValidLimit(k) {
			return nil, fmt.Errorf("%s.limits: unknown limit %q: as, core, cpu, fsize, nofile or nproc", sectionFormRunner, k)
		}
		n, err := cast.ToUint64E(v)
		if err != nil {
			return nil, fmt.Errorf("%s.limits.%s: %w", sectionFormRunner, k, err)
		}
		m[k] = n
	}
	return m, nil
}

func startFormRunner() error {
	if err := setup(sectionFormRunner); err != nil {
		return err
	}
	s := sectionFormRunner
	limits, err := formRunnerLimits()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	slots, uidBase := viper.GetInt(s+".slots"), viper.GetInt(s+".uid_base")
	listen := viper.GetString(s + ".egress.listen")
	host, portText, err := net.SplitHostPort(listen)
	if err != nil {
		return fmt.Errorf("%s.egress.listen: %w", s, err)
	}
	if ip := net.ParseIP(host); ip == nil || ip.To4() == nil || !ip.IsLoopback() {
		return fmt.Errorf("%s.egress.listen: %s is not an IPv4 address of the loopback", s, listen)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return fmt.Errorf("%s.egress.listen: %w", s, err)
	}
	switch {
	case !formrunner.HasNetwork():
		slog.Info("form runner: no network, the scripts reach no host")
	case viper.GetBool(s + ".egress.firewall"):
		if err := formrunner.Firewall(uidBase, slots, host, port); err != nil {
			return fmt.Errorf("the firewall of the scripts (%s.egress.firewall): %w", s, err)
		}
		slog.Info(fmt.Sprintf("form runner: the scripts reach the network only by the egress proxy %s", listen))
	default:
		slog.Warn("form runner: no firewall, the scripts reach the network of the runner")
	}
	hostname, _ := os.Hostname()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	d := &formrunner.Daemon{
		Redis:      newRedis(),
		ID:         fmt.Sprintf("%s-%d", hostname, os.Getpid()),
		Version:    version.Version(),
		Slots:      slots,
		UIDBase:    uidBase,
		WorkRoot:   viper.GetString(s + ".directories.work"),
		Limits:     limits,
		Helper:     []string{exe, "form-runner", "sandbox"},
		MaxTimeout: viper.GetDuration(s + ".max_timeout"),
		Egress:     &formrunner.Egress{Listen: listen, UIDBase: uidBase, Slots: slots, Log: slog.Default()},
		Log:        slog.Default(),
	}
	if err := d.Run(ctx); err != nil && ctx.Err() == nil {
		return err
	}
	slog.Info("form runner stopped")
	return nil
}
