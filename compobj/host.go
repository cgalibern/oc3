package compobj

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
)

type (
	// Host is what a compliance object reaches of the system: the node it
	// runs on (OSHost), or a mock one (MockHost) where the tests of the
	// object run, in the collector when the object is saved.
	Host interface {
		ReadFile(path string) ([]byte, error)
		// WriteFile replaces the file atomically. A mode, uid or gid of -1
		// keeps the one of the file replaced, 0644 root for a new file.
		WriteFile(path string, data []byte, mode, uid, gid int) error
		// Stat follows the symlinks, Lstat does not. Both return
		// fs.ErrNotExist for a missing path.
		Stat(path string) (FileInfo, error)
		Lstat(path string) (FileInfo, error)
		// Mkdir creates the directory and its parents.
		Mkdir(path string, mode int) error
		Chmod(path string, mode int) error
		Chown(path string, uid, gid int) error
		Symlink(target, path string) error
		Readlink(path string) (string, error)
		Remove(path string) error
		// RemoveAll removes the path and what it holds.
		RemoveAll(path string) error
		ReadDir(path string) ([]string, error)
		Glob(pattern string) ([]string, error)
		// Exec runs argv, no shell, and returns its exit code and outputs.
		// A command not found exits 127.
		Exec(ctx context.Context, c Command) (Result, error)
		LookPath(name string) (string, error)
		Getenv(name string) (string, bool)
		Environ() []string
		Hostname() string
		Now() time.Time
		Signal(pid int, sig string) error
		HTTPGet(ctx context.Context, r HTTPRequest) ([]byte, error)
		// DialTLS returns the certificates a TLS server presents, and
		// whether they are trusted, without changing anything.
		DialTLS(ctx context.Context, r TLSRequest) (TLSResult, error)
	}

	// FileInfo is what an object knows of a path.
	FileInfo struct {
		// Type is "file", "dir", "link" or "other".
		Type string
		// Mode holds the permission bits, setuid, setgid and sticky
		// included, as chmod takes them.
		Mode   int
		UID    int
		GID    int
		Size   int64
		MTime  time.Time
		Target string
	}

	Command struct {
		Argv    []string
		Stdin   string
		Env     []string
		Timeout time.Duration
	}

	Result struct {
		RC     int
		Stdout string
		Stderr string
	}

	HTTPRequest struct {
		URL      string
		User     string
		Password string
		Insecure bool
		Timeout  time.Duration
		// MaxSize bounds the body read.
		MaxSize int64
	}

	// OSHost is the node.
	OSHost struct{}
)

// MaxHTTPSize is the largest body an object downloads by default.
const MaxHTTPSize = 64 << 20

var _ Host = OSHost{}

func (OSHost) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

func (OSHost) WriteFile(path string, data []byte, mode, uid, gid int) error {
	if st, err := os.Stat(path); err == nil {
		sys, _ := st.Sys().(*syscall.Stat_t)
		if mode < 0 {
			mode = chmodBits(st.Mode())
		}
		if sys != nil {
			if uid < 0 {
				uid = int(sys.Uid)
			}
			if gid < 0 {
				gid = int(sys.Gid)
			}
		}
	}
	if mode < 0 {
		mode = 0o644
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".compobj-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, fileMode(mode)); err != nil {
		return err
	}
	if uid >= 0 || gid >= 0 {
		if err := os.Lchown(tmpName, uid, gid); err != nil {
			return err
		}
	}
	return os.Rename(tmpName, path)
}

func (OSHost) Stat(path string) (FileInfo, error) {
	st, err := os.Stat(path)
	if err != nil {
		return FileInfo{}, err
	}
	return fileInfoOf(path, st), nil
}

func (OSHost) Lstat(path string) (FileInfo, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return FileInfo{}, err
	}
	return fileInfoOf(path, st), nil
}

func fileInfoOf(path string, st fs.FileInfo) FileInfo {
	fi := FileInfo{Mode: chmodBits(st.Mode()), Size: st.Size(), MTime: st.ModTime(), UID: -1, GID: -1}
	switch {
	case st.Mode().IsRegular():
		fi.Type = "file"
	case st.IsDir():
		fi.Type = "dir"
	case st.Mode()&fs.ModeSymlink != 0:
		fi.Type = "link"
		fi.Target, _ = os.Readlink(path)
	default:
		fi.Type = "other"
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		fi.UID, fi.GID = int(sys.Uid), int(sys.Gid)
	}
	return fi
}

// chmodBits returns the bits of a mode as chmod takes them.
func chmodBits(m fs.FileMode) int {
	bits := int(m.Perm())
	if m&fs.ModeSetuid != 0 {
		bits |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		bits |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		bits |= 0o1000
	}
	return bits
}

// fileMode returns the os mode of chmod bits.
func fileMode(bits int) fs.FileMode {
	m := fs.FileMode(bits & 0o777)
	if bits&0o4000 != 0 {
		m |= fs.ModeSetuid
	}
	if bits&0o2000 != 0 {
		m |= fs.ModeSetgid
	}
	if bits&0o1000 != 0 {
		m |= fs.ModeSticky
	}
	return m
}

func (OSHost) Mkdir(path string, mode int) error { return os.MkdirAll(path, fileMode(mode)) }
func (OSHost) Chmod(path string, mode int) error { return os.Chmod(path, fileMode(mode)) }
func (OSHost) Chown(path string, uid, gid int) error {
	return os.Lchown(path, uid, gid)
}
func (OSHost) Symlink(target, path string) error    { return os.Symlink(target, path) }
func (OSHost) Readlink(path string) (string, error) { return os.Readlink(path) }
func (OSHost) Remove(path string) error             { return os.Remove(path) }
func (OSHost) RemoveAll(path string) error          { return os.RemoveAll(path) }
func (OSHost) Now() time.Time                       { return time.Now() }

func (OSHost) ReadDir(path string) ([]string, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names, nil
}

func (OSHost) Glob(pattern string) ([]string, error) {
	l, err := filepath.Glob(pattern)
	sort.Strings(l)
	return l, err
}

func (OSHost) Exec(ctx context.Context, c Command) (Result, error) {
	if len(c.Argv) == 0 {
		return Result{}, errors.New("exec: empty command")
	}
	path, err := exec.LookPath(c.Argv[0])
	if err != nil {
		return Result{RC: 127, Stderr: fmt.Sprintf("%s: command not found\n", c.Argv[0])}, nil
	}
	if c.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, path, c.Argv[1:]...)
	if c.Env != nil {
		cmd.Env = append(os.Environ(), c.Env...)
	}
	if c.Stdin != "" {
		cmd.Stdin = strings.NewReader(c.Stdin)
	}
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		rc := ee.ExitCode()
		if rc < 0 {
			// killed: by the timeout or a signal
			rc = 128 + 9
			if ctx.Err() != nil {
				errOut.WriteString(fmt.Sprintf("%s: %s\n", c.Argv[0], ctx.Err()))
			}
		}
		return Result{RC: rc, Stdout: out.String(), Stderr: errOut.String()}, nil
	case err != nil:
		return Result{}, err
	}
	return Result{Stdout: out.String(), Stderr: errOut.String()}, nil
}

func (OSHost) LookPath(name string) (string, error) { return exec.LookPath(name) }
func (OSHost) Getenv(name string) (string, bool)    { return os.LookupEnv(name) }
func (OSHost) Environ() []string                    { return os.Environ() }

func (OSHost) Hostname() string {
	h, _ := os.Hostname()
	return strings.ToLower(h)
}

// signals are the signals an object may send.
var signals = map[string]syscall.Signal{
	"HUP":  syscall.SIGHUP,
	"TERM": syscall.SIGTERM,
	"KILL": syscall.SIGKILL,
	"USR1": syscall.SIGUSR1,
	"USR2": syscall.SIGUSR2,
}

func (OSHost) Signal(pid int, sig string) error {
	s, ok := signals[strings.TrimPrefix(strings.ToUpper(sig), "SIG")]
	if !ok {
		return fmt.Errorf("unsupported signal %s", sig)
	}
	return syscall.Kill(pid, s)
}

func (OSHost) HTTPGet(ctx context.Context, r HTTPRequest) ([]byte, error) {
	timeout := r.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy:           http.ProxyFromEnvironment,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: r.Insecure},
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.URL, nil)
	if err != nil {
		return nil, err
	}
	if r.User != "" {
		// credentials go through an encrypted transport only
		if req.URL.Scheme != "https" {
			return nil, fmt.Errorf("refuse to send credentials through a non-encrypted transport: %s", req.URL.Redacted())
		}
		req.SetBasicAuth(r.User, r.Password)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", req.URL.Redacted(), resp.Status)
	}
	max := r.MaxSize
	if max <= 0 {
		max = MaxHTTPSize
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: larger than %d bytes", req.URL.Redacted(), max)
	}
	return b, nil
}
