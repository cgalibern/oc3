//go:build !linux

package formrunner

import "errors"

// ValidLimit tells whether name is a limit a sandbox may set: none out of
// Linux.
func ValidLimit(string) bool { return false }

// Helper is the sandbox helper, of Linux only.
func Helper([]string) error { return errors.New("the sandbox of the form scripts needs Linux") }

// HasNetwork tells whether the runner has a network: never asked out of
// Linux.
func HasNetwork() bool { return false }

// Firewall is of Linux only.
func Firewall(int, int, string, int) error {
	return errors.New("the firewall of the form scripts needs Linux")
}
