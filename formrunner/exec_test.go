package formrunner

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func writeScript(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

// lines collects the lines of a script, by stream.
type lines struct {
	mu  sync.Mutex
	out []string
	err []string
}

func (l *lines) add(s string, stream int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if stream == 0 {
		l.out = append(l.out, s)
	} else {
		l.err = append(l.err, s)
	}
}

func run(ctx context.Context, cmd Command, args []string, vars map[string]string, timeout time.Duration, onLine func(string, int)) (int, error) {
	return Run(ctx, Spec{Command: cmd, Args: args, Env: vars, Timeout: timeout}, onLine)
}

func TestRunEnvironment(t *testing.T) {
	t.Setenv("OC3_DB_PASSWORD", "secret")
	s := writeScript(t, filepath.Join(t.TempDir(), "env.sh"), "#!/bin/sh\nenv\npwd\necho \"$1|$2\"\necho oops >&2\nprintf 'no end'\nexit 3\n")
	var l lines
	code, err := run(context.Background(), PathCommand(s), []string{`{"a":1}`, "out1"}, map[string]string{"OC3_FORM_ID": "7"}, 10*time.Second, l.add)
	if err != nil || code != 3 {
		t.Fatalf("code %d, err %v", code, err)
	}
	all := strings.Join(l.out, "")
	for _, want := range []string{"OC3_FORM_ID=7\n", "LANG=C.UTF-8\n", `{"a":1}|out1` + "\n"} {
		if !strings.Contains(all, want) {
			t.Errorf("stdout lacks %q:\n%s", want, all)
		}
	}
	if strings.Contains(all, "OC3_DB_PASSWORD") || strings.Contains(all, "secret") {
		t.Errorf("the environment of the caller leaked:\n%s", all)
	}
	if last := l.out[len(l.out)-1]; last != "no end" {
		t.Errorf("last line %q", last)
	}
	if len(l.err) != 1 || l.err[0] != "oops\n" {
		t.Errorf("stderr %q", l.err)
	}
	// the working directory, also HOME and TMPDIR, is removed after the run
	var home string
	for _, line := range l.out {
		if strings.HasPrefix(line, "HOME=") {
			home = strings.TrimSpace(strings.TrimPrefix(line, "HOME="))
		}
	}
	if home == "" || !strings.Contains(all, home+"\n") {
		t.Errorf("HOME %q is not the working directory", home)
	}
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Errorf("working directory %s left: %v", home, err)
	}
}

func TestRunLongLine(t *testing.T) {
	s := writeScript(t, filepath.Join(t.TempDir(), "long.sh"), "#!/bin/sh\nhead -c 150000 /dev/zero | tr '\\0' a\necho\necho end\n")
	var l lines
	if code, err := run(context.Background(), PathCommand(s), nil, nil, 10*time.Second, l.add); err != nil || code != 0 {
		t.Fatalf("code %d, err %v", code, err)
	}
	if len(l.out) != 4 || len(l.out[0]) != MaxLine+1 || len(l.out[2]) != 150000-2*MaxLine+1 || l.out[3] != "end\n" {
		var sizes []int
		for _, s := range l.out {
			sizes = append(sizes, len(s))
		}
		t.Errorf("lines of %v", sizes)
	}
}

func TestContentCommand(t *testing.T) {
	var l lines
	code, err := run(context.Background(), ContentCommand("hello", "sh", []byte("echo \"hello $1 from $(basename $0) in $PWD\"\nexit 4\n")),
		[]string{"world"}, nil, 10*time.Second, l.add)
	if err != nil || code != 4 {
		t.Fatalf("code %d, err %v", code, err)
	}
	// run from a temporary working directory of its own
	if len(l.out) != 1 || !strings.HasPrefix(l.out[0], "hello world from hello in /") || !strings.Contains(l.out[0], "/oc3-form-script-") {
		t.Errorf("stdout %q", l.out)
	}
	// a runtime the host has not is an error of the run
	if _, err := run(context.Background(), ContentCommand("x", "perl", []byte("x")), nil, nil, time.Second, l.add); err == nil {
		t.Errorf("unknown runtime ran")
	}
	for _, name := range []string{"", "a/b", "..", "."} {
		if _, err := run(context.Background(), ContentCommand(name, "sh", []byte("true")), nil, nil, time.Second, l.add); err == nil {
			t.Errorf("name %q accepted", name)
		}
	}
}

// alive tells a process of the pid file still runs.
func alive(t *testing.T, pidFile string) bool {
	t.Helper()
	b, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("pid file: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		if !running(pid) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
	return true
}

// running tells the process runs, a zombie not.
func running(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return syscall.Kill(pid, 0) == nil
	}
	// pid (comm) state ...
	s := string(b)
	if i := strings.LastIndexByte(s, ')'); i > 0 && i+2 < len(s) {
		return s[i+2] != 'Z'
	}
	return true
}

// requireSignals skips a test needing to kill a process where the kernel
// refuses it, as the AppArmor profile of a container on some kernels does.
func requireSignals(t *testing.T) {
	t.Helper()
	cmd := exec.Command("sleep", "1")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Wait() }()
	if err := cmd.Process.Kill(); err != nil {
		t.Skipf("this host refuses to kill a child process: %v", err)
	}
}

func TestRunTimeoutKillsTheGroup(t *testing.T) {
	requireSignals(t)
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	s := writeScript(t, filepath.Join(t.TempDir(), "slow.sh"), "#!/bin/sh\nsleep 30 &\necho $! > "+pidFile+"\necho started\nsleep 30\n")
	var l lines
	begin := time.Now()
	_, err := run(context.Background(), PathCommand(s), nil, nil, 500*time.Millisecond, l.add)
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("err %v", err)
	}
	if d := time.Since(begin); d > 5*time.Second {
		t.Errorf("killed after %s", d)
	}
	if len(l.out) != 1 || l.out[0] != "started\n" {
		t.Errorf("stdout %q", l.out)
	}
	if alive(t, pidFile) {
		t.Errorf("the child of the script outlived the timeout")
	}
}

func TestRunLeftChildKilled(t *testing.T) {
	requireSignals(t)
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	s := writeScript(t, filepath.Join(t.TempDir(), "bg.sh"), "#!/bin/sh\nsleep 30 &\necho $! > "+pidFile+"\necho bye\nexit 0\n")
	var l lines
	begin := time.Now()
	code, err := run(context.Background(), PathCommand(s), nil, nil, time.Minute, l.add)
	if err != nil || code != 0 {
		t.Fatalf("code %d, err %v", code, err)
	}
	if d := time.Since(begin); d > WaitDelay+3*time.Second {
		t.Errorf("returned after %s", d)
	}
	if alive(t, pidFile) {
		t.Errorf("the child left by the script still runs")
	}
}

func TestRunCanceled(t *testing.T) {
	s := writeScript(t, filepath.Join(t.TempDir(), "slow.sh"), "#!/bin/sh\nsleep 30\n")
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	if _, err := run(ctx, PathCommand(s), nil, nil, time.Minute, func(string, int) {}); !errors.Is(err, context.Canceled) {
		t.Errorf("err %v", err)
	}
}

// TestRunUnkillable: a script the kill can't stop, as under the AppArmor
// profile of a container on some kernels, does not hold the run past its
// timeout and the grace. Run where kill works, it is killed.
func TestRunUnkillable(t *testing.T) {
	s := writeScript(t, filepath.Join(t.TempDir(), "slow.sh"), "#!/bin/sh\nsleep 20\n")
	begin := time.Now()
	_, err := run(context.Background(), PathCommand(s), nil, nil, 300*time.Millisecond, func(string, int) {})
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("err %v", err)
	}
	if d := time.Since(begin); d > 300*time.Millisecond+WaitDelay+2*time.Second {
		t.Errorf("returned after %s", d)
	}
}

func TestEnvOverride(t *testing.T) {
	env := Env("/w", map[string]string{"PATH": "/x", "A": "b"})
	want := []string{"A=b", "HOME=/w", "LANG=C.UTF-8", "PATH=/x", "TMPDIR=/w"}
	if strings.Join(env, " ") != strings.Join(want, " ") {
		t.Errorf("%q", env)
	}
}
