package formrunner

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Sandbox is where the runner runs a script: as a uid of its own, one a slot
// of the runner, so that the scripts running together can't touch each other
// and all the processes of a script are known by their uid, killed after it;
// with limits, and without the privileges a setuid program would give, which
// the helper, oc3 form-runner sandbox, sets before it executes the script.
type Sandbox struct {
	UID, GID int
	// WorkRoot is the directory of the working directories, the temporary
	// directory when "".
	WorkRoot string
	// Limits are the resource limits of the script, by name (Limit), "0"
	// meaning none for core and a limit of 0 otherwise.
	Limits map[string]uint64
	// Helper is the command of the helper, the arguments of the script
	// following.
	Helper []string
}

func (s *Sandbox) workRoot() string {
	if s == nil {
		return ""
	}
	return s.WorkRoot
}

// own gives the working directory, and the script written there, to the uid
// of the sandbox.
func (s *Sandbox) own(workdir string) error {
	if s == nil {
		return nil
	}
	return filepath.Walk(workdir, func(p string, _ os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(p, s.UID, s.GID)
	})
}

// wrap returns the command running argv in the sandbox, and its attributes:
// its own process group, and the uid and gid of the sandbox, no other group.
func (s *Sandbox) wrap(argv []string) ([]string, *syscall.SysProcAttr, error) {
	attr := &syscall.SysProcAttr{Setpgid: true}
	if s == nil {
		return argv, attr, nil
	}
	if len(s.Helper) == 0 {
		return nil, nil, fmt.Errorf("no sandbox helper")
	}
	attr.Credential = &syscall.Credential{Uid: uint32(s.UID), Gid: uint32(s.GID), Groups: []uint32{}}
	l := append([]string{}, s.Helper...)
	names := make([]string, 0, len(s.Limits))
	for name := range s.Limits {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		l = append(l, "--limit", name+"="+strconv.FormatUint(s.Limits[name], 10))
	}
	return append(append(l, "--"), argv...), attr, nil
}

// reap kills every process of the uid of the sandbox, what a script left
// running out of its process group: a script started as a slot ends with
// nothing of it left when the next starts there.
func (s *Sandbox) reap() {
	if s == nil {
		return
	}
	for i := 0; i < 10; i++ {
		pids := uidProcesses(s.UID)
		if len(pids) == 0 {
			return
		}
		for _, pid := range pids {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// Reap kills every process of the uids, what a runner left running when it
// stopped.
func Reap(uids ...int) {
	for _, uid := range uids {
		(&Sandbox{UID: uid}).reap()
	}
}

// uidProcesses returns the processes of the real or effective uid, from
// /proc, but the zombies.
func uidProcesses(uid int) []int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var pids []int
	want := strconv.Itoa(uid)
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "status"))
		if err != nil {
			continue
		}
		zombie := false
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			switch {
			case len(f) >= 2 && f[0] == "State:":
				// dead already, its parent to reap it
				zombie = f[1] == "Z" || f[1] == "X"
			case len(f) >= 3 && f[0] == "Uid:":
				if !zombie && (f[1] == want || f[2] == want) {
					pids = append(pids, pid)
				}
			}
		}
	}
	return pids
}
