// Package formrunner runs the scripts of the script outputs of the forms: in
// the server itself, as the historical collector did, or in a runner of their
// own, oc3 form-runner, which takes them from a Redis queue and runs each in a
// sandbox (sandbox.go): a uid of its own, limits, no privilege to gain, an
// environment of its own, a throwaway working directory, and nothing of the
// collector, neither its database nor its files nor its secrets, the runner
// having none.
package formrunner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Path is the PATH of a script.
const Path = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"

// WaitDelay bounds the wait for the output of a script killed, or of the
// processes it left holding its output.
const WaitDelay = 2 * time.Second

// MaxLine bounds a line of the output of a script, in bytes: a longer one is
// cut in lines of that size.
const MaxLine = 64 << 10

// ErrTimeout tells a script ran past its timeout, killed.
var ErrTimeout = errors.New("timed out")

// Runtimes are the runtimes of the scripts, by name, with their interpreter:
// none for a binary, run itself.
var Runtimes = map[string]string{"sh": "sh", "bash": "bash", "python3": "python3", "binary": ""}

// Interpreter returns the path of the interpreter of a runtime, "" for a
// binary, an error when the host has none.
func Interpreter(runtime string) (string, error) {
	interp, ok := Runtimes[runtime]
	switch {
	case !ok:
		return "", fmt.Errorf("unknown runtime %q: sh, bash, python3 or binary", runtime)
	case interp == "":
		return "", nil
	}
	for _, dir := range filepath.SplitList(Path) {
		p := filepath.Join(dir, interp)
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("the runtime %s is not installed", runtime)
}

// Installed returns the runtimes the host has, sorted.
func Installed() []string {
	var l []string
	for r := range Runtimes {
		if _, err := Interpreter(r); err == nil {
			l = append(l, r)
		}
	}
	sort.Strings(l)
	return l
}

// Env returns the environment of a script: a PATH, a home and a temporary
// directory of its own, then the variables given, which may override them.
func Env(workdir string, vars map[string]string) []string {
	m := map[string]string{
		"PATH":   Path,
		"HOME":   workdir,
		"TMPDIR": workdir,
		"LANG":   "C.UTF-8",
	}
	for k, v := range vars {
		m[k] = v
	}
	l := make([]string, 0, len(m))
	for k, v := range m {
		l = append(l, k+"="+v)
	}
	sort.Strings(l)
	return l
}

// Command prepares the command of a script in its working directory, the
// script written there when it comes with its content.
type Command func(workdir string) ([]string, error)

// PathCommand is the command of a script of the host.
func PathCommand(path string) Command {
	return func(string) ([]string, error) { return []string{path}, nil }
}

// ContentCommand writes the script, of the runtime, in the working directory
// of its run as name, and returns its command: its interpreter and the
// script, or the script itself.
func ContentCommand(name, runtime string, content []byte) Command {
	return func(workdir string) ([]string, error) {
		interp, err := Interpreter(runtime)
		if err != nil {
			return nil, err
		}
		if name == "" || name != filepath.Base(name) || name == "." || name == ".." {
			return nil, fmt.Errorf("invalid script name %q", name)
		}
		p := filepath.Join(workdir, name)
		if err := os.WriteFile(p, content, 0o700); err != nil {
			return nil, err
		}
		if interp == "" {
			return []string{p}, nil
		}
		return []string{interp, p}, nil
	}
}

// MaxResult bounds the result a script writes on its file descriptor 3, in
// bytes.
const MaxResult = 1 << 20

// WorkdirVar, in the value of a variable of a script, is replaced by its
// working directory, as a file given to it is named there.
const WorkdirVar = "${OC3_WORKDIR}"

// Spec is a run of a script.
type Spec struct {
	Command Command
	Args    []string
	// Env are the variables of the script, over those of Env, WorkdirVar in
	// their values replaced by its working directory.
	Env map[string]string
	// Stdin is the standard input of the script.
	Stdin []byte
	// Files are written in its working directory, by name, readable by it
	// only: the secrets it is given, for instance.
	Files   map[string][]byte
	Timeout time.Duration
	// Result, when set, receives what the script wrote on its file
	// descriptor 3, MaxResult bytes at most.
	Result *[]byte
	// Sandbox, when set, runs the script in it; in the process of the caller,
	// with its uid, when nil.
	Sandbox *Sandbox
}

// writeFiles writes the files of a run in its working directory.
func writeFiles(workdir string, files map[string][]byte) error {
	for name, b := range files {
		if name == "" || name != filepath.Base(name) || name == "." || name == ".." {
			return fmt.Errorf("invalid file name %q", name)
		}
		if err := os.WriteFile(filepath.Join(workdir, name), b, 0o400); err != nil {
			return err
		}
	}
	return nil
}

// lineWriter calls emit for each line written, cut at MaxLine, the last one,
// without its end of line, at flush.
type lineWriter struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	emit func(string)
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf.Write(p)
	for {
		i := bytes.IndexByte(w.buf.Bytes(), '\n')
		switch {
		case i >= 0 && i < MaxLine:
			w.emit(string(w.buf.Next(i + 1)))
		case w.buf.Len() >= MaxLine:
			w.emit(string(w.buf.Next(MaxLine)) + "\n")
		default:
			return len(p), nil
		}
	}
}

func (w *lineWriter) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.buf.Len() > 0 {
		w.emit(w.buf.String())
		w.buf.Reset()
	}
}

// Run runs the script with its arguments in a temporary directory of its own,
// removed after, in a process group killed whole at the timeout or when ctx
// ends, and in its sandbox, all the processes of its uid: each line of its
// stdout and stderr goes to onLine, stream 0 and 1. It returns the exit code,
// and an error when the script could not run or was killed.
func Run(ctx context.Context, spec Spec, onLine func(line string, stream int)) (int, error) {
	workdir, err := os.MkdirTemp(spec.Sandbox.workRoot(), "oc3-form-script-")
	if err != nil {
		return -1, err
	}
	defer func() {
		spec.Sandbox.reap()
		_ = os.RemoveAll(workdir)
	}()
	argv, err := spec.Command(workdir)
	if err != nil {
		return -1, err
	}
	if err := writeFiles(workdir, spec.Files); err != nil {
		return -1, err
	}
	if err := spec.Sandbox.own(workdir); err != nil {
		return -1, err
	}

	ctx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()
	argv, attr, err := spec.Sandbox.wrap(append(argv, spec.Args...))
	if err != nil {
		return -1, err
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = workdir
	vars := make(map[string]string, len(spec.Env))
	for k, v := range spec.Env {
		vars[k] = strings.ReplaceAll(v, WorkdirVar, workdir)
	}
	cmd.Env = Env(workdir, vars)
	cmd.SysProcAttr = attr
	if spec.Stdin != nil {
		cmd.Stdin = bytes.NewReader(spec.Stdin)
	}
	// the result, on the file descriptor 3 of the script
	var result *resultReader
	if spec.Result != nil {
		r, w, err := os.Pipe()
		if err != nil {
			return -1, err
		}
		defer func() { _ = r.Close() }()
		cmd.ExtraFiles = []*os.File{w}
		result = readResult(r)
		defer func() { _ = w.Close() }()
	}
	cmd.Cancel = func() error {
		// the group: a child of the script holding its output is killed too,
		// the script alone when the group can't be
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = WaitDelay
	stdout := &lineWriter{emit: func(s string) { onLine(s, 0) }}
	stderr := &lineWriter{emit: func(s string) { onLine(s, 1) }}
	cmd.Stdout, cmd.Stderr = stdout, stderr

	if err := cmd.Start(); err != nil {
		return -1, err
	}
	if len(cmd.ExtraFiles) > 0 {
		// the script holds it, the end of its writes is its exit
		_ = cmd.ExtraFiles[0].Close()
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err = <-done:
	case <-ctx.Done():
		// Wait returns once the kill is done; a kill refused, as by the
		// AppArmor profile of a container on some kernels, leaves the script
		// running: the run gives up on it after the grace.
		select {
		case err = <-done:
		case <-time.After(WaitDelay + time.Second):
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return -1, fmt.Errorf("%w, and could not be killed: pid %d left running", ErrTimeout, cmd.Process.Pid)
			}
			return -1, fmt.Errorf("%w, and could not be killed: pid %d left running", ctx.Err(), cmd.Process.Pid)
		}
	}
	// what the script left running in its group dies with it: nothing
	// outlives the run, nor its timeout
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	stdout.flush()
	stderr.flush()
	if result != nil {
		b, err := result.wait()
		switch {
		case err != nil:
			onLine(fmt.Sprintf("result dropped: %s\n", err), 1)
		case len(b) > 0:
			*spec.Result = b
		}
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return -1, ErrTimeout
	}
	if ctx.Err() != nil {
		return -1, ctx.Err()
	}
	if errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState != nil {
		// the script exited, a process it left holding its output killed
		return cmd.ProcessState.ExitCode(), nil
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				// killed by a signal, as by one of its limits: the code of a
				// shell
				onLine(fmt.Sprintf("killed by signal %s\n", ws.Signal()), 1)
				return 128 + int(ws.Signal()), nil
			}
			return exitErr.ExitCode(), nil
		}
		return -1, err
	}
	return 0, nil
}

// resultReader reads the result of a script, MaxResult bytes at most.
type resultReader struct {
	done chan struct{}
	b    []byte
	err  error
}

func readResult(r io.Reader) *resultReader {
	rr := &resultReader{done: make(chan struct{})}
	go func() {
		defer close(rr.done)
		b, err := io.ReadAll(io.LimitReader(r, MaxResult+1))
		switch {
		case err != nil:
			rr.err = err
		case len(b) > MaxResult:
			rr.err = fmt.Errorf("the result is larger than %d bytes", MaxResult)
			// drain, not to block the writer
			_, _ = io.Copy(io.Discard, r)
		default:
			rr.b = b
		}
	}()
	return rr
}

// wait returns the result once its writers closed it, or after a grace: a
// process left holding it, killed, may not be gone yet.
func (rr *resultReader) wait() ([]byte, error) {
	select {
	case <-rr.done:
		return rr.b, rr.err
	case <-time.After(WaitDelay):
		return nil, errors.New("the result was not closed")
	}
}
