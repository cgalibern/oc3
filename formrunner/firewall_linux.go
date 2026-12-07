package formrunner

import (
	"fmt"
	"net"
	"os/exec"
	"strconv"
	"strings"
)

// firewallChain is the chain of the rules of the uids of the scripts.
const firewallChain = "OC3_FORM_SCRIPTS"

// HasNetwork tells whether the network namespace of the runner has an
// interface besides the loopback.
func HasNetwork() bool {
	l, err := net.Interfaces()
	if err != nil {
		return true
	}
	for _, i := range l {
		if i.Flags&net.FlagLoopback == 0 {
			return true
		}
	}
	return false
}

// Firewall rejects every connection of the uids of the slots but those to
// the egress proxy, on the loopback at port: a script reaches the network
// only through it. The rules are of the network namespace of the runner,
// replaced at each start.
func Firewall(uidBase, slots int, host string, port int) error {
	owner := strconv.Itoa(uidBase) + "-" + strconv.Itoa(uidBase+slots-1)
	for _, cmd := range []string{"iptables", "ip6tables"} {
		run := func(args ...string) error {
			out, err := exec.Command(cmd, append([]string{"-w"}, args...)...).CombinedOutput()
			if err != nil {
				return fmt.Errorf("%s %s: %w: %s", cmd, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
			}
			return nil
		}
		_ = run("-N", firewallChain)
		if err := run("-F", firewallChain); err != nil {
			return err
		}
		jump := []string{"OUTPUT", "-m", "owner", "--uid-owner", owner, "-j", firewallChain}
		for run(append([]string{"-D"}, jump...)...) == nil {
		}
		if err := run(append([]string{"-I"}, jump...)...); err != nil {
			return err
		}
		if cmd == "iptables" {
			if err := run("-A", firewallChain, "-o", "lo", "-p", "tcp", "-d", host, "--dport", strconv.Itoa(port), "-j", "ACCEPT"); err != nil {
				return err
			}
		}
		if err := run("-A", firewallChain, "-j", "REJECT"); err != nil {
			return err
		}
	}
	return nil
}
