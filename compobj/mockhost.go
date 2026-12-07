package compobj

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

type (
	// MockHost is a host held in memory: files, the answers of commands and
	// of urls, the environment. It records the commands run and the signals
	// sent. The tests of the objects run on it.
	MockHost struct {
		Files   map[string]*MockFile
		Answers map[string][]MockAnswer
		URLs    map[string]string
		Env     map[string]string
		Name    string
		Clock   time.Time
		Paths   map[string]string
		Ran     []Command
		Signals []string
		// TLS are the servers DialTLS reaches, by "host:port"; Dialed
		// records the requests, as "host:port", " servername=" and
		// " starttls=" added when set.
		TLS      map[string]MockTLS
		Dialed   []string
		answered map[string]int
	}

	// MockTLS is a TLS server of the mock host: the certificates it
	// presents, DER, or the error of the connection.
	MockTLS struct {
		Certs       [][]byte
		VerifyError string
		Err         string
	}

	// MockAnswer is an answer of a command, and what the command changes
	// of the files, as useradd adds a line to /etc/passwd.
	MockAnswer struct {
		Result
		Files  map[string]*MockFile
		Remove []string
	}

	MockFile struct {
		// Type is "file", "dir" or "link".
		Type    string
		Content string
		Mode    int
		UID     int
		GID     int
		Target  string
		// MTime is the last change, the clock of the host when the mock
		// created or wrote the file.
		MTime time.Time
	}
)

var _ Host = (*MockHost)(nil)

// NewMockHost returns an empty host named node1.example.com, with / only.
func NewMockHost() *MockHost {
	return &MockHost{
		Files:    map[string]*MockFile{"/": {Type: "dir", Mode: 0o755}},
		Answers:  map[string][]MockAnswer{},
		URLs:     map[string]string{},
		Env:      map[string]string{},
		Paths:    map[string]string{},
		TLS:      map[string]MockTLS{},
		Name:     "node1.example.com",
		Clock:    time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC),
		answered: map[string]int{},
	}
}

func notExist(op, p string) error { return &fs.PathError{Op: op, Path: p, Err: fs.ErrNotExist} }

// AddFile adds a file, its parent directories created.
func (m *MockHost) AddFile(p string, f *MockFile) {
	p = path.Clean(p)
	m.mkdirAll(path.Dir(p), 0o755)
	if f.MTime.IsZero() {
		f.MTime = m.Clock
	}
	m.Files[p] = f
}

func (m *MockHost) mkdirAll(p string, mode int) {
	for d := path.Clean(p); ; d = path.Dir(d) {
		if _, ok := m.Files[d]; !ok {
			m.Files[d] = &MockFile{Type: "dir", Mode: mode, MTime: m.Clock}
		}
		if d == "/" || d == "." {
			return
		}
	}
}

// resolve follows the symlinks of the last element of p.
func (m *MockHost) resolve(p string) (string, *MockFile, error) {
	p = path.Clean(p)
	for i := 0; i < 16; i++ {
		f, ok := m.Files[p]
		if !ok {
			return p, nil, notExist("stat", p)
		}
		if f.Type != "link" {
			return p, f, nil
		}
		t := f.Target
		if !path.IsAbs(t) {
			t = path.Join(path.Dir(p), t)
		}
		p = path.Clean(t)
	}
	return p, nil, fmt.Errorf("%s: too many levels of symbolic links", p)
}

func (m *MockHost) ReadFile(p string) ([]byte, error) {
	_, f, err := m.resolve(p)
	if err != nil {
		return nil, err
	}
	if f.Type == "dir" {
		return nil, fmt.Errorf("read %s: is a directory", p)
	}
	return []byte(f.Content), nil
}

func (m *MockHost) WriteFile(p string, data []byte, mode, uid, gid int) error {
	rp, f, err := m.resolve(p)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if _, ok := m.Files[path.Dir(rp)]; !ok {
		return notExist("open", p)
	}
	if f == nil {
		f = &MockFile{Type: "file", Mode: 0o644}
		m.Files[rp] = f
	}
	f.Content = string(data)
	f.MTime = m.Clock
	if mode >= 0 {
		f.Mode = mode
	}
	if uid >= 0 {
		f.UID = uid
	}
	if gid >= 0 {
		f.GID = gid
	}
	return nil
}

func (f *MockFile) info() FileInfo {
	return FileInfo{Type: f.Type, Mode: f.Mode, UID: f.UID, GID: f.GID, Size: int64(len(f.Content)),
		MTime: f.MTime, Target: f.Target}
}

func (m *MockHost) Stat(p string) (FileInfo, error) {
	_, f, err := m.resolve(p)
	if err != nil {
		return FileInfo{}, err
	}
	return f.info(), nil
}

func (m *MockHost) Lstat(p string) (FileInfo, error) {
	f, ok := m.Files[path.Clean(p)]
	if !ok {
		return FileInfo{}, notExist("lstat", p)
	}
	return f.info(), nil
}

func (m *MockHost) Mkdir(p string, mode int) error {
	if f, ok := m.Files[path.Clean(p)]; ok && f.Type != "dir" {
		return fmt.Errorf("mkdir %s: file exists", p)
	}
	m.mkdirAll(p, mode)
	return nil
}

func (m *MockHost) Chmod(p string, mode int) error {
	_, f, err := m.resolve(p)
	if err != nil {
		return err
	}
	f.Mode = mode
	return nil
}

func (m *MockHost) Chown(p string, uid, gid int) error {
	f, ok := m.Files[path.Clean(p)]
	if !ok {
		return notExist("lchown", p)
	}
	if uid >= 0 {
		f.UID = uid
	}
	if gid >= 0 {
		f.GID = gid
	}
	return nil
}

func (m *MockHost) Symlink(target, p string) error {
	p = path.Clean(p)
	if _, ok := m.Files[p]; ok {
		return fmt.Errorf("symlink %s: file exists", p)
	}
	if _, ok := m.Files[path.Dir(p)]; !ok {
		return notExist("symlink", p)
	}
	m.Files[p] = &MockFile{Type: "link", Target: target, Mode: 0o777, MTime: m.Clock}
	return nil
}

func (m *MockHost) Readlink(p string) (string, error) {
	f, ok := m.Files[path.Clean(p)]
	if !ok {
		return "", notExist("readlink", p)
	}
	if f.Type != "link" {
		return "", fmt.Errorf("readlink %s: invalid argument", p)
	}
	return f.Target, nil
}

func (m *MockHost) Remove(p string) error {
	p = path.Clean(p)
	if _, ok := m.Files[p]; !ok {
		return notExist("remove", p)
	}
	prefix := strings.TrimSuffix(p, "/") + "/"
	for k := range m.Files {
		if strings.HasPrefix(k, prefix) {
			return fmt.Errorf("remove %s: directory not empty", p)
		}
	}
	delete(m.Files, p)
	return nil
}

func (m *MockHost) ReadDir(p string) ([]string, error) {
	_, f, err := m.resolve(p)
	if err != nil {
		return nil, err
	}
	if f.Type != "dir" {
		return nil, fmt.Errorf("readdir %s: not a directory", p)
	}
	dir := path.Clean(p)
	var names []string
	for k := range m.Files {
		if k != dir && path.Dir(k) == dir {
			names = append(names, path.Base(k))
		}
	}
	sort.Strings(names)
	return names, nil
}

func (m *MockHost) Glob(pattern string) ([]string, error) {
	var l []string
	for k := range m.Files {
		ok, err := path.Match(pattern, k)
		if err != nil {
			return nil, err
		}
		if ok {
			l = append(l, k)
		}
	}
	sort.Strings(l)
	return l, nil
}

// Exec answers with the answers of the command line, in their order, the
// last one again once they are all used.
func (m *MockHost) Exec(_ context.Context, c Command) (Result, error) {
	if len(c.Argv) == 0 {
		return Result{}, errors.New("exec: empty command")
	}
	m.Ran = append(m.Ran, c)
	key := strings.Join(c.Argv, " ")
	answers, ok := m.Answers[key]
	if !ok || len(answers) == 0 {
		if _, err := m.LookPath(c.Argv[0]); err != nil {
			return Result{RC: 127, Stderr: c.Argv[0] + ": command not found\n"}, nil
		}
		return Result{RC: 1, Stderr: "mock: no answer for: " + key + "\n"}, nil
	}
	i := m.answered[key]
	if i >= len(answers) {
		i = len(answers) - 1
	}
	m.answered[key]++
	a := answers[i]
	for _, p := range a.Remove {
		delete(m.Files, path.Clean(p))
	}
	for p, f := range a.Files {
		copied := *f
		m.AddFile(p, &copied)
	}
	return a.Result, nil
}

// LookPath finds the commands given an answer or a path.
func (m *MockHost) LookPath(name string) (string, error) {
	if p, ok := m.Paths[name]; ok {
		if p == "" {
			return "", fmt.Errorf("%s: executable file not found in $PATH", name)
		}
		return p, nil
	}
	for k := range m.Answers {
		if k == name || strings.HasPrefix(k, name+" ") {
			return "/usr/bin/" + name, nil
		}
	}
	return "", fmt.Errorf("%s: executable file not found in $PATH", name)
}

func (m *MockHost) Getenv(name string) (string, bool) {
	v, ok := m.Env[name]
	return v, ok
}

func (m *MockHost) Environ() []string {
	l := make([]string, 0, len(m.Env))
	for k, v := range m.Env {
		l = append(l, k+"="+v)
	}
	sort.Strings(l)
	return l
}

func (m *MockHost) Hostname() string { return m.Name }
func (m *MockHost) Now() time.Time   { return m.Clock }

func (m *MockHost) RemoveAll(p string) error {
	p = path.Clean(p)
	prefix := strings.TrimSuffix(p, "/") + "/"
	for k := range m.Files {
		if k == p || strings.HasPrefix(k, prefix) {
			delete(m.Files, k)
		}
	}
	return nil
}

func (m *MockHost) Signal(pid int, sig string) error {
	m.Signals = append(m.Signals, fmt.Sprintf("%s %d", sig, pid))
	return nil
}

func (m *MockHost) HTTPGet(_ context.Context, r HTTPRequest) ([]byte, error) {
	s, ok := m.URLs[r.URL]
	if !ok {
		return nil, fmt.Errorf("%s: 404 Not Found", r.URL)
	}
	return []byte(s), nil
}

// DialTLS answers from TLS, a server not in it refusing the connection. The
// chain is verified unless the server has a VerifyError.
func (m *MockHost) DialTLS(_ context.Context, r TLSRequest) (TLSResult, error) {
	addr := net.JoinHostPort(r.Host, strconv.Itoa(r.Port))
	line := addr
	if r.ServerName != "" {
		line += " servername=" + r.ServerName
	}
	if r.StartTLS != "" {
		line += " starttls=" + r.StartTLS
	}
	m.Dialed = append(m.Dialed, line)
	s, ok := m.TLS[addr]
	if !ok {
		return TLSResult{}, fmt.Errorf("dial tcp %s: connect: connection refused", addr)
	}
	if s.Err != "" {
		return TLSResult{}, errors.New(s.Err)
	}
	res := TLSResult{Certs: s.Certs, Version: "TLS 1.3", CipherSuite: "TLS_AES_128_GCM_SHA256"}
	if r.Verify {
		res.Verified, res.VerifyError = s.VerifyError == "", s.VerifyError
	}
	return res, nil
}
