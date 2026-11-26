package formrunner

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The test binary is the sandbox helper too, as oc3 form-runner sandbox is.
const helperArg = "formrunner-sandbox-helper"

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == helperArg {
		err := Helper(os.Args[2:])
		_, _ = os.Stderr.WriteString("helper: " + err.Error() + "\n")
		os.Exit(127)
	}
	os.Exit(m.Run())
}

const testUID = 31000

// testSandbox returns a sandbox of a uid of its own, the helper the test
// binary copied where that uid can execute it; the test is skipped unless
// run as root, the only one switching uids.
func testSandbox(t *testing.T, slot int) *Sandbox {
	t.Helper()
	if os.Getuid() != 0 {
		t.Skip("the sandbox needs root")
	}
	dir, err := os.MkdirTemp("", "formrunner-helper-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	helper := filepath.Join(dir, "helper")
	src, err := os.Open(exe)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = src.Close() }()
	dst, err := os.OpenFile(helper, os.O_CREATE|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(dst, src); err != nil {
		t.Fatal(err)
	}
	if err := dst.Close(); err != nil {
		t.Fatal(err)
	}
	return &Sandbox{
		UID:    testUID + slot,
		GID:    testUID + slot,
		Limits: map[string]uint64{"nofile": 64, "core": 0, "nproc": 50},
		Helper: []string{helper, helperArg},
	}
}

func TestSandbox(t *testing.T) {
	sb := testSandbox(t, 0)
	var l lines
	script := `id -u; id -g; id -G; ulimit -n; grep "Max processes" /proc/self/limits | tr -s " " | cut -d" " -f3
grep NoNewPrivs /proc/self/status
touch "$HOME/mine" && echo writable
cat /proc/1/environ >/dev/null 2>&1 && echo "read pid 1" || echo "pid 1 closed"
umask
`
	code, err := Run(context.Background(), Spec{
		Command: ContentCommand("check", "sh", []byte(script)),
		Timeout: 10 * time.Second,
		Sandbox: sb,
	}, l.add)
	if err != nil || code != 0 {
		t.Fatalf("code %d, err %v, stderr %q", code, err, l.err)
	}
	got := strings.Join(l.out, "")
	for _, want := range []string{"31000\n31000\n31000\n64\n50\n", "NoNewPrivs:\t1\n", "writable\n", "pid 1 closed\n", "0077\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
}

// A script that leaves a process out of its group, a daemon, has it killed
// with all the processes of its uid.
func TestSandboxReapsTheUID(t *testing.T) {
	requireSignals(t)
	sb := testSandbox(t, 1)
	dir, err := os.MkdirTemp("", "formrunner-reap-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(dir, "daemon.pid")
	script := "setsid sleep 30 </dev/null >/dev/null 2>&1 &\necho $! > " + pidFile + "\n"
	code, err := Run(context.Background(), Spec{
		Command: ContentCommand("daemon", "sh", []byte(script)),
		Timeout: 10 * time.Second,
		Sandbox: sb,
	}, func(string, int) {})
	if err != nil || code != 0 {
		t.Fatalf("code %d, err %v", code, err)
	}
	if alive(t, pidFile) {
		t.Errorf("the daemon of the script outlived it")
	}
	if pids := uidProcesses(sb.UID); len(pids) != 0 {
		t.Errorf("processes of the uid left: %v", pids)
	}
}

func TestHelperRefusesRoot(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("run as root only")
	}
	if err := Helper([]string{"--", "true"}); err == nil || !strings.Contains(err.Error(), "root") {
		t.Errorf("err %v", err)
	}
	if err := Helper([]string{"--limit", "stack=1", "--", "true"}); err == nil {
		t.Errorf("unknown limit accepted")
	}
}
