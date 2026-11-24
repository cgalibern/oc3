package compobj

import (
	"context"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"time"

	lua "github.com/yuin/gopher-lua"
)

// TestResult is the result of a test of a class.
type TestResult struct {
	Name     string   `json:"name"`
	OK       bool     `json:"ok"`
	Got      int      `json:"got"`
	Output   string   `json:"output"`
	Failures []string `json:"failures,omitempty"`
}

// RunTests runs the tests of the class of the chunk src, each on a mock
// host of its own, the libraries of libs at hand. A test is a table:
//
//	{
//	  name = "...",
//	  action = "check",            -- check (default), fixable or fix
//	  rule = { ... },              -- or rules = { {...}, {...} }
//	  env = { K = "v" },           -- the environment
//	  hostname = "node1.example.com",
//	  files = { ["/etc/x"] = "content" or { content=, mode="0644", uid=,
//	            gid=, type="dir"|"link", target=, mtime=unix seconds } },
//	  exec = { ["cmd arg"] = { rc=, stdout=, stderr=, files = { ... },
//	           remove = { path, ... } } or a list of answers, in their
//	           order; files and remove are what the command changes },
//	  now = 1767268800,            -- the clock, unix seconds
//	  paths = { cmd = "/usr/sbin/cmd" or "" for a command not found },
//	  urls = { ["https://..."] = "body" },
//	  certs = { ["host:port"] = "PEM certificates, the leaf first" or
//	            { pem=, verify_error=, error= } },
//	  want_dials = { "host:port servername=x starttls=smtp" },
//	  want = OK,                   -- the exit code
//	  want_files = { ["/etc/x"] = "content" or { ... } or false (absent) },
//	  want_ran = { "cmd arg", ... },  -- run, in this order
//	  want_not_ran = { "cmd arg" },   -- or a command name
//	  want_out = { "text", ... },     -- in the output
//	  want_stdin = { ["cmd arg"] = "the stdin it got" },
//	  want_signals = { "HUP 123" },
//	}
//
// The error of a class that does not load is returned. A test runs
// TestTimeout at most, the load LoadTimeout, and the tests left when ctx
// ends fail unrun: a class written in the collector may loop.
func RunTests(ctx context.Context, name string, src []byte, libs fs.FS) ([]TestResult, error) {
	probe := &Engine{Host: NewMockHost(), Classes: libs}
	loadCtx, cancel := context.WithTimeout(ctx, LoadTimeout)
	defer cancel()
	r := probe.newRun(loadCtx, false)
	defer r.close()
	obj, err := r.load(name, src)
	if err != nil {
		return nil, err
	}
	tests, ok := obj.RawGetString("tests").(*lua.LTable)
	if !ok || tests.Len() == 0 {
		return nil, fmt.Errorf("%s: the class has no tests", name)
	}
	var results []TestResult
	for i := 1; i <= tests.Len(); i++ {
		spec, ok := FromLua(tests.RawGetInt(i)).(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s: test %d is not a table", name, i)
		}
		if ctx.Err() != nil {
			res := TestResult{Name: fmt.Sprintf("test %d", i), Failures: []string{"not run: " + ctx.Err().Error()}}
			if s, ok := spec["name"].(string); ok {
				res.Name = s
			}
			results = append(results, res)
			continue
		}
		results = append(results, runTest(ctx, name, src, libs, i, spec))
	}
	return results, nil
}

// TestTimeout bounds a test of a class.
const TestTimeout = 10 * time.Second

func runTest(ctx context.Context, name string, src []byte, libs fs.FS, i int, spec map[string]any) TestResult {
	ctx, cancel := context.WithTimeout(ctx, TestTimeout)
	defer cancel()
	res := TestResult{Name: fmt.Sprintf("test %d", i)}
	if s, ok := spec["name"].(string); ok {
		res.Name = s
	}
	fail := func(format string, args ...any) { res.Failures = append(res.Failures, fmt.Sprintf(format, args...)) }
	m := NewMockHost()
	if s, ok := spec["hostname"].(string); ok {
		m.Name = s
	}
	for k, v := range asMap(spec["env"]) {
		m.Env[k] = fmt.Sprint(v)
	}
	if now, ok := spec["now"].(float64); ok {
		m.Clock = time.Unix(int64(now), 0).UTC()
	}
	for p, v := range asMap(spec["files"]) {
		f, err := mockFile(v)
		if err != nil {
			fail("files %s: %s", p, err)
			continue
		}
		m.AddFile(p, f)
	}
	for k, v := range asMap(spec["exec"]) {
		answers := []any{v}
		if l, ok := v.([]any); ok {
			answers = l
		}
		for _, a := range answers {
			am := asMap(a)
			ans := MockAnswer{Result: Result{Stdout: str(am["stdout"]), Stderr: str(am["stderr"])}}
			if rc, ok := am["rc"].(float64); ok {
				ans.RC = int(rc)
			}
			for p, v := range asMap(am["files"]) {
				f, err := mockFile(v)
				if err != nil {
					fail("exec %s files %s: %s", k, p, err)
					continue
				}
				if ans.Files == nil {
					ans.Files = map[string]*MockFile{}
				}
				ans.Files[p] = f
			}
			for _, p := range asList(am["remove"]) {
				ans.Remove = append(ans.Remove, str(p))
			}
			m.Answers[k] = append(m.Answers[k], ans)
		}
	}

	for k, v := range asMap(spec["paths"]) {
		m.Paths[k] = str(v)
	}
	for k, v := range asMap(spec["urls"]) {
		m.URLs[k] = str(v)
	}
	for k, v := range asMap(spec["certs"]) {
		sm := asMap(v)
		if s, ok := v.(string); ok {
			sm = map[string]any{"pem": s}
		}
		s := MockTLS{VerifyError: str(sm["verify_error"]), Err: str(sm["error"])}
		if p := str(sm["pem"]); p != "" {
			ders, err := ParseCerts([]byte(p), true)
			if err != nil {
				fail("certs %s: %s", k, err)
			}
			s.Certs = ders
		}
		m.TLS[k] = s
	}
	action := ActionCheck
	if s, ok := spec["action"].(string); ok {
		action = s
	}
	var rules []any
	if l, ok := spec["rules"].([]any); ok {
		rules = l
	} else if rule, ok := spec["rule"]; ok {
		rules = []any{rule}
	}
	var out strings.Builder
	e := &Engine{Host: m, Classes: libs, Out: &out, Err: &out}
	res.Got = e.runSource(ctx, name, src, "", action, rules)
	res.Output = out.String()
	if want, ok := spec["want"].(float64); !ok {
		fail("the test has no want")
	} else if res.Got != int(want) {
		fail("exit code %d, want %d", res.Got, int(want))
	}
	paths := make([]string, 0)
	for p := range asMap(spec["want_files"]) {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		checkFile(m, p, asMap(spec["want_files"])[p], fail)
	}
	ran := make([]string, 0, len(m.Ran))
	for _, c := range m.Ran {
		ran = append(ran, strings.Join(c.Argv, " "))
	}
	next := 0
	for _, w := range asList(spec["want_ran"]) {
		found := false
		for j := next; j < len(ran); j++ {
			if ran[j] == str(w) {
				found, next = true, j+1
				break
			}
		}
		if !found {
			fail("not run, in this order: %s (ran: %s)", str(w), strings.Join(ran, " | "))
		}
	}
	for _, w := range asList(spec["want_not_ran"]) {
		for _, c := range ran {
			if c == str(w) || strings.HasPrefix(c, str(w)+" ") {
				fail("run: %s", c)
			}
		}
	}
	for line, want := range asMap(spec["want_stdin"]) {
		found := false
		for _, c := range m.Ran {
			if strings.Join(c.Argv, " ") == line {
				found = true
				if c.Stdin != str(want) {
					fail("stdin of %s:\n%s\nwant:\n%s", line, c.Stdin, str(want))
				}
			}
		}
		if !found {
			fail("not run: %s", line)
		}
	}
	for _, w := range asList(spec["want_out"]) {
		if !strings.Contains(res.Output, str(w)) {
			fail("output has no %q", str(w))
		}
	}
	for _, w := range asList(spec["want_dials"]) {
		found := false
		for _, d := range m.Dialed {
			found = found || d == str(w)
		}
		if !found {
			fail("not dialed: %s (dialed: %s)", str(w), strings.Join(m.Dialed, " | "))
		}
	}
	for _, w := range asList(spec["want_signals"]) {
		found := false
		for _, s := range m.Signals {
			found = found || s == str(w)
		}
		if !found {
			fail("signal %s not sent (sent: %v)", str(w), m.Signals)
		}
	}
	res.OK = len(res.Failures) == 0
	return res
}

func checkFile(m *MockHost, p string, want any, fail func(string, ...any)) {
	got, exists := m.Files[path.Clean(p)]
	if b, ok := want.(bool); ok && !b {
		if exists {
			fail("file %s exists", p)
		}
		return
	}
	if !exists {
		fail("file %s does not exist", p)
		return
	}
	w, err := mockFile(want)
	if err != nil {
		fail("want_files %s: %s", p, err)
		return
	}
	spec := asMap(want)
	if s, ok := want.(string); ok {
		spec = map[string]any{"content": s}
	}
	if _, ok := spec["type"]; ok && got.Type != w.Type {
		fail("file %s is a %s, want a %s", p, got.Type, w.Type)
	}
	if _, ok := spec["content"]; ok && got.Content != w.Content {
		fail("file %s holds:\n%s\nwant:\n%s", p, got.Content, w.Content)
	}
	if _, ok := spec["mode"]; ok && got.Mode != w.Mode {
		fail("file %s mode %04o, want %04o", p, got.Mode, w.Mode)
	}
	if _, ok := spec["uid"]; ok && got.UID != w.UID {
		fail("file %s uid %d, want %d", p, got.UID, w.UID)
	}
	if _, ok := spec["gid"]; ok && got.GID != w.GID {
		fail("file %s gid %d, want %d", p, got.GID, w.GID)
	}
	if _, ok := spec["target"]; ok && got.Target != w.Target {
		fail("link %s targets %s, want %s", p, got.Target, w.Target)
	}
}

func mockFile(v any) (*MockFile, error) {
	if s, ok := v.(string); ok {
		return &MockFile{Type: "file", Content: s, Mode: 0o644}, nil
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("a content or a table expected")
	}
	f := &MockFile{Type: "file", Content: str(m["content"]), Mode: 0o644}
	if t, ok := m["type"].(string); ok {
		f.Type = t
		if t == "dir" {
			f.Mode = 0o755
		}
		if t == "link" {
			f.Mode = 0o777
		}
	}
	f.Target = str(m["target"])
	if v, ok := m["mode"]; ok {
		mode, err := ParseMode(v)
		if err != nil {
			return nil, err
		}
		f.Mode = mode
	}
	if v, ok := m["uid"].(float64); ok {
		f.UID = int(v)
	}
	if v, ok := m["gid"].(float64); ok {
		f.GID = int(v)
	}
	if v, ok := m["mtime"].(float64); ok {
		f.MTime = time.Unix(int64(v), 0).UTC()
	}
	return f, nil
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func asList(v any) []any {
	switch v := v.(type) {
	case []any:
		return v
	case string:
		return []any{v}
	}
	return nil
}

func str(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case string:
		return v
	case float64:
		if v == float64(int64(v)) {
			return fmt.Sprint(int64(v))
		}
	}
	return fmt.Sprint(v)
}
