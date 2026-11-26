package formrunner

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// limits are the resource limits a sandbox may set, by name.
var limits = map[string]int{
	"as":     unix.RLIMIT_AS,
	"core":   unix.RLIMIT_CORE,
	"cpu":    unix.RLIMIT_CPU,
	"fsize":  unix.RLIMIT_FSIZE,
	"nofile": unix.RLIMIT_NOFILE,
	"nproc":  unix.RLIMIT_NPROC,
}

// ValidLimit tells whether name is a limit a sandbox may set.
func ValidLimit(name string) bool { _, ok := limits[name]; return ok }

// Helper is the sandbox helper, the command line after its name: --limit
// name=value..., --, the script and its arguments. Already of the uid of the
// sandbox, it sets the limits, forbids gaining privileges, and executes the
// script in its place; it returns only on an error.
func Helper(args []string) error {
	var argv []string
	set := map[int]uint64{}
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "--":
			argv = args[i+1:]
			i = len(args)
		case a == "--limit" && i+1 < len(args):
			i++
			name, value, _ := strings.Cut(args[i], "=")
			res, ok := limits[name]
			if !ok {
				return fmt.Errorf("unknown limit %q", name)
			}
			v, err := strconv.ParseUint(value, 10, 64)
			if err != nil {
				return fmt.Errorf("invalid limit %s: %w", args[i], err)
			}
			set[res] = v
		default:
			return fmt.Errorf("unexpected argument %q", a)
		}
	}
	if len(argv) == 0 {
		return errors.New("no command")
	}
	if os.Getuid() == 0 || os.Geteuid() == 0 {
		return errors.New("the sandbox does not run a script as root")
	}
	for res, v := range set {
		if err := unix.Setrlimit(res, &unix.Rlimit{Cur: v, Max: v}); err != nil {
			return fmt.Errorf("set limit %d: %w", res, err)
		}
	}
	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("no new privileges: %w", err)
	}
	unix.Umask(0o077)
	path, err := exec.LookPath(argv[0])
	if err != nil {
		return err
	}
	return syscall.Exec(path, argv, os.Environ())
}
