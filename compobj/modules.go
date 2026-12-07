package compobj

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	lua "github.com/yuin/gopher-lua"
)

// The modules of the engine. A function reading the system returns nil and
// an error message on failure, as Lua does; a function changing it raises
// the error, which ends the rule as a NOK.

func (r *run) logModule() *lua.LTable {
	L := r.L
	write := func(w func() io.Writer) lua.LGFunction {
		return func(L *lua.LState) int {
			fmt.Fprintln(w(), r.format(L))
			return 0
		}
	}
	return L.SetFuncs(L.NewTable(), map[string]lua.LGFunction{
		// log.info(fmt, ...) and log.err(fmt, ...), as string.format
		"info": write(r.e.out),
		"err":  write(r.e.err),
	})
}

// format returns the arguments formatted as string.format does, the first
// one alone as it is.
func (r *run) format(L *lua.LState) string {
	n := L.GetTop()
	if n <= 1 {
		return L.ToStringMeta(L.Get(1)).String()
	}
	format := L.GetField(L.GetGlobal("string"), "format")
	args := make([]lua.LValue, 0, n)
	for i := 1; i <= n; i++ {
		args = append(args, L.Get(i))
	}
	if err := L.CallByParam(lua.P{Fn: format, NRet: 1, Protect: true}, args...); err != nil {
		return L.ToStringMeta(L.Get(1)).String()
	}
	s := L.Get(-1).String()
	L.Pop(1)
	return s
}

func pushErr(L *lua.LState, err error) int {
	L.Push(lua.LNil)
	L.Push(lua.LString(err.Error()))
	return 2
}

// ParseMode returns the chmod bits of a mode of a rule: the octal digits of
// a string ("0644", "644") or of a number written so (644), as the rules
// hold them.
func ParseMode(v any) (int, error) {
	var s string
	switch v := v.(type) {
	case string:
		s = v
	case float64:
		s = strconv.FormatInt(int64(v), 10)
	case int:
		s = strconv.Itoa(v)
	default:
		return 0, fmt.Errorf("invalid mode %v", v)
	}
	s = strings.TrimSpace(s)
	n, err := strconv.ParseUint(s, 8, 32)
	if err != nil || n > 0o7777 {
		return 0, fmt.Errorf("invalid mode %q", s)
	}
	return int(n), nil
}

// modeArg returns the chmod bits of argument n: a number of bits, or an
// octal string.
func modeArg(L *lua.LState, n int) int {
	switch v := L.Get(n).(type) {
	case lua.LNumber:
		return int(v)
	case lua.LString:
		m, err := ParseMode(string(v))
		if err != nil {
			L.ArgError(n, err.Error())
		}
		return m
	}
	L.ArgError(n, "mode expected")
	return 0
}

func intField(t *lua.LTable, k string, def int) int {
	if t == nil {
		return def
	}
	if v, ok := t.RawGetString(k).(lua.LNumber); ok {
		return int(v)
	}
	return def
}

func (r *run) fileInfoTable(fi FileInfo) *lua.LTable {
	t := r.L.NewTable()
	t.RawSetString("type", lua.LString(fi.Type))
	t.RawSetString("mode", lua.LNumber(fi.Mode))
	t.RawSetString("uid", lua.LNumber(fi.UID))
	t.RawSetString("gid", lua.LNumber(fi.GID))
	t.RawSetString("size", lua.LNumber(fi.Size))
	t.RawSetString("mtime", lua.LNumber(fi.MTime.Unix()))
	if fi.Target != "" {
		t.RawSetString("target", lua.LString(fi.Target))
	}
	return t
}

func (r *run) fsModule() *lua.LTable {
	L, h := r.L, r.e.Host
	stat := func(f func(string) (FileInfo, error)) lua.LGFunction {
		return func(L *lua.LState) int {
			fi, err := f(L.CheckString(1))
			if errors.Is(err, fs.ErrNotExist) {
				L.Push(lua.LNil)
				return 1
			}
			if err != nil {
				return pushErr(L, err)
			}
			L.Push(r.fileInfoTable(fi))
			return 1
		}
	}
	change := func(what string, f func(L *lua.LState) error) lua.LGFunction {
		return func(L *lua.LState) int {
			r.refuseChange("fs." + what)
			if err := f(L); err != nil {
				L.RaiseError("fs.%s: %s", what, err)
			}
			return 0
		}
	}
	return L.SetFuncs(L.NewTable(), map[string]lua.LGFunction{
		// fs.read(path): the content, or nil and the error
		"read": func(L *lua.LState) int {
			b, err := h.ReadFile(L.CheckString(1))
			if err != nil {
				return pushErr(L, err)
			}
			L.Push(lua.LString(b))
			return 1
		},
		// fs.stat(path), fs.lstat(path): {type, mode, uid, gid, size,
		// mtime, target}, nil for a missing path
		"stat":  stat(h.Stat),
		"lstat": stat(h.Lstat),
		"exists": func(L *lua.LState) int {
			_, err := h.Lstat(L.CheckString(1))
			L.Push(lua.LBool(err == nil))
			return 1
		},
		"readlink": func(L *lua.LState) int {
			s, err := h.Readlink(L.CheckString(1))
			if err != nil {
				return pushErr(L, err)
			}
			L.Push(lua.LString(s))
			return 1
		},
		// fs.list(dir): the names in the directory, sorted
		"list": func(L *lua.LState) int {
			names, err := h.ReadDir(L.CheckString(1))
			if err != nil {
				return pushErr(L, err)
			}
			L.Push(ToLua(L, stringsAny(names)))
			return 1
		},
		"glob": func(L *lua.LState) int {
			names, err := h.Glob(L.CheckString(1))
			if err != nil {
				return pushErr(L, err)
			}
			L.Push(ToLua(L, stringsAny(names)))
			return 1
		},
		// fs.hash(path, "md5"|"sha256"): the hex digest of the content
		"hash": func(L *lua.LState) int {
			b, err := h.ReadFile(L.CheckString(1))
			if err != nil {
				return pushErr(L, err)
			}
			s, err := digest(L.OptString(2, "sha256"), b)
			if err != nil {
				L.ArgError(2, err.Error())
			}
			L.Push(lua.LString(s))
			return 1
		},
		// fs.mode(v): the chmod bits of a mode of a rule ("644", 644)
		"mode": func(L *lua.LState) int {
			m, err := ParseMode(FromLua(L.CheckAny(1)))
			if err != nil {
				return pushErr(L, err)
			}
			L.Push(lua.LNumber(m))
			return 1
		},
		// fs.octal(bits): "0644"
		"octal": func(L *lua.LState) int {
			L.Push(lua.LString(fmt.Sprintf("%04o", L.CheckInt(1))))
			return 1
		},
		// fs.write(path, content [, {mode=, uid=, gid=}]): an atomic
		// replace, keeping the mode and owner of the file unless given
		"write": change("write", func(L *lua.LState) error {
			opts := L.OptTable(3, nil)
			mode := -1
			if opts != nil && opts.RawGetString("mode") != lua.LNil {
				L.Push(opts.RawGetString("mode"))
				mode = modeArg(L, L.GetTop())
				L.Pop(1)
			}
			return h.WriteFile(L.CheckString(1), []byte(L.CheckString(2)), mode, intField(opts, "uid", -1), intField(opts, "gid", -1))
		}),
		// fs.mkdir(path [, mode]): the directory and its parents
		"mkdir": change("mkdir", func(L *lua.LState) error {
			mode := 0o755
			if L.GetTop() >= 2 {
				mode = modeArg(L, 2)
			}
			return h.Mkdir(L.CheckString(1), mode)
		}),
		"chmod": change("chmod", func(L *lua.LState) error {
			return h.Chmod(L.CheckString(1), modeArg(L, 2))
		}),
		// fs.chown(path, uid, gid): -1 keeps one, the link itself changed
		"chown": change("chown", func(L *lua.LState) error {
			return h.Chown(L.CheckString(1), L.CheckInt(2), L.CheckInt(3))
		}),
		"symlink": change("symlink", func(L *lua.LState) error {
			return h.Symlink(L.CheckString(1), L.CheckString(2))
		}),
		// fs.remove(path): a file, a link or an empty directory
		"remove": change("remove", func(L *lua.LState) error {
			return h.Remove(L.CheckString(1))
		}),
	})
}

func digest(algo string, b []byte) (string, error) {
	var hh hash.Hash
	switch algo {
	case "md5":
		hh = md5.New()
	case "sha256":
		hh = sha256.New()
	default:
		return "", fmt.Errorf("unsupported hash %q: md5 or sha256", algo)
	}
	hh.Write(b)
	return hex.EncodeToString(hh.Sum(nil)), nil
}

func stringsAny(l []string) []any {
	a := make([]any, len(l))
	for i, s := range l {
		a[i] = s
	}
	return a
}

// command returns the command of the arguments: an argv table, and options
// {stdin=, env={K=V}, timeout=seconds}.
func command(L *lua.LState) Command {
	argv := L.CheckTable(1)
	var c Command
	for i := 1; i <= argv.Len(); i++ {
		c.Argv = append(c.Argv, L.ToStringMeta(argv.RawGetInt(i)).String())
	}
	if len(c.Argv) == 0 {
		L.ArgError(1, "empty command")
	}
	if opts := L.OptTable(2, nil); opts != nil {
		c.Stdin = luaString(opts.RawGetString("stdin"))
		if env, ok := opts.RawGetString("env").(*lua.LTable); ok {
			env.ForEach(func(k, v lua.LValue) { c.Env = append(c.Env, k.String()+"="+v.String()) })
			sort.Strings(c.Env)
		}
		if t, ok := opts.RawGetString("timeout").(lua.LNumber); ok {
			c.Timeout = time.Duration(float64(t) * float64(time.Second))
		}
	}
	return c
}

func (r *run) cmdModule() *lua.LTable {
	L, h := r.L, r.e.Host
	exec := func(changes bool) lua.LGFunction {
		return func(L *lua.LState) int {
			if changes {
				r.refuseChange("cmd.change")
			}
			res, err := h.Exec(r.ctx, command(L))
			if err != nil {
				L.RaiseError("cmd: %s", err)
			}
			t := L.NewTable()
			t.RawSetString("rc", lua.LNumber(res.RC))
			t.RawSetString("stdout", lua.LString(res.Stdout))
			t.RawSetString("stderr", lua.LString(res.Stderr))
			L.Push(t)
			return 1
		}
	}
	return L.SetFuncs(L.NewTable(), map[string]lua.LGFunction{
		// cmd.read(argv [, opts]): a command reading the system, allowed
		// in a check; cmd.change(argv [, opts]): a command changing it,
		// refused in a check. No shell. Both return {rc, stdout, stderr},
		// rc 127 for a command not found.
		"read":   exec(false),
		"change": exec(true),
		// cmd.which(name): the path of the command, or nil
		"which": func(L *lua.LState) int {
			p, err := h.LookPath(L.CheckString(1))
			if err != nil {
				L.Push(lua.LNil)
				return 1
			}
			L.Push(lua.LString(p))
			return 1
		},
	})
}

func (r *run) sysModule() *lua.LTable {
	L, h := r.L, r.e.Host
	t := L.SetFuncs(L.NewTable(), map[string]lua.LGFunction{
		// sys.getenv(name): the value, or nil
		"getenv": func(L *lua.LState) int {
			v, ok := h.Getenv(L.CheckString(1))
			if !ok {
				L.Push(lua.LNil)
				return 1
			}
			L.Push(lua.LString(v))
			return 1
		},
		// sys.os_release(): the fields of /etc/os-release, {} without it
		"os_release": func(L *lua.LState) int {
			t := L.NewTable()
			b, err := h.ReadFile("/etc/os-release")
			if err != nil {
				b, _ = h.ReadFile("/usr/lib/os-release")
			}
			for _, line := range strings.Split(string(b), "\n") {
				k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
				if !ok || strings.HasPrefix(k, "#") {
					continue
				}
				if u, err := strconv.Unquote(v); err == nil {
					v = u
				} else {
					v = strings.Trim(v, `'"`)
				}
				t.RawSetString(k, lua.LString(v))
			}
			L.Push(t)
			return 1
		},
		// sys.time(): the clock, unix seconds
		"time": func(L *lua.LState) int {
			L.Push(lua.LNumber(h.Now().Unix()))
			return 1
		},
		// sys.signal(pid, "HUP"): refused in a check
		"signal": func(L *lua.LState) int {
			r.refuseChange("sys.signal")
			if err := h.Signal(L.CheckInt(1), L.CheckString(2)); err != nil {
				L.RaiseError("sys.signal: %s", err)
			}
			return 0
		},
		// sys.sleep(seconds), at most a minute
		"sleep": func(L *lua.LState) int {
			d := time.Duration(float64(L.CheckNumber(1)) * float64(time.Second))
			if d > time.Minute {
				d = time.Minute
			}
			if _, ok := h.(*MockHost); ok {
				return 0
			}
			select {
			case <-time.After(d):
			case <-r.ctx.Done():
			}
			return 0
		},
	})
	hostname := h.Hostname()
	short, _, _ := strings.Cut(hostname, ".")
	t.RawSetString("hostname", lua.LString(hostname))
	t.RawSetString("short_hostname", lua.LString(short))
	t.RawSetString("os", lua.LString(runtime.GOOS))
	t.RawSetString("arch", lua.LString(runtime.GOARCH))
	t.RawSetString("fixing", lua.LBool(r.canChange))
	return t
}

func (r *run) httpModule() *lua.LTable {
	L, h := r.L, r.e.Host
	return L.SetFuncs(L.NewTable(), map[string]lua.LGFunction{
		// http.get(url [, {user=, password=, insecure=, timeout=,
		// max_size=}]): the body, or nil and the error. Credentials go
		// through https only.
		"get": func(L *lua.LState) int {
			req := HTTPRequest{URL: L.CheckString(1)}
			if opts := L.OptTable(2, nil); opts != nil {
				req.User = luaString(opts.RawGetString("user"))
				req.Password = luaString(opts.RawGetString("password"))
				req.Insecure = lua.LVAsBool(opts.RawGetString("insecure"))
				if t, ok := opts.RawGetString("timeout").(lua.LNumber); ok {
					req.Timeout = time.Duration(float64(t) * float64(time.Second))
				}
				req.MaxSize = int64(intField(opts, "max_size", 0))
			}
			b, err := h.HTTPGet(r.ctx, req)
			if err != nil {
				return pushErr(L, err)
			}
			L.Push(lua.LString(b))
			return 1
		},
	})
}

func (r *run) jsonModule() *lua.LTable {
	L := r.L
	return L.SetFuncs(L.NewTable(), map[string]lua.LGFunction{
		"encode": func(L *lua.LState) int {
			b, err := json.Marshal(FromLua(L.CheckAny(1)))
			if err != nil {
				return pushErr(L, err)
			}
			L.Push(lua.LString(b))
			return 1
		},
		// json.decode(s): the value, or nil and the error
		"decode": func(L *lua.LState) int {
			var v any
			if err := json.Unmarshal([]byte(L.CheckString(1)), &v); err != nil {
				return pushErr(L, err)
			}
			L.Push(ToLua(L, v))
			return 1
		},
	})
}

// ToLua returns the Lua value of a JSON value.
func ToLua(L *lua.LState, v any) lua.LValue {
	switch v := v.(type) {
	case nil:
		return lua.LNil
	case bool:
		return lua.LBool(v)
	case float64:
		return lua.LNumber(v)
	case int:
		return lua.LNumber(v)
	case int64:
		return lua.LNumber(v)
	case string:
		return lua.LString(v)
	case []any:
		t := L.NewTable()
		for _, x := range v {
			t.Append(ToLua(L, x))
		}
		return t
	case map[string]any:
		t := L.NewTable()
		for k, x := range v {
			t.RawSetString(k, ToLua(L, x))
		}
		return t
	}
	return lua.LString(fmt.Sprint(v))
}

// FromLua returns the JSON value of a Lua value: a table of keys 1..n is a
// list, any other a map; an empty one an empty map.
func FromLua(v lua.LValue) any {
	switch v := v.(type) {
	case *lua.LNilType:
		return nil
	case lua.LBool:
		return bool(v)
	case lua.LNumber:
		return float64(v)
	case lua.LString:
		return string(v)
	case *lua.LTable:
		n := v.Len()
		count := 0
		v.ForEach(func(_, _ lua.LValue) { count++ })
		if n > 0 && n == count {
			l := make([]any, 0, n)
			for i := 1; i <= n; i++ {
				l = append(l, FromLua(v.RawGetInt(i)))
			}
			return l
		}
		m := map[string]any{}
		v.ForEach(func(k, x lua.LValue) { m[k.String()] = FromLua(x) })
		return m
	case *lua.LFunction:
		return nil
	}
	return v.String()
}

// maxPattern bounds the length of a regular expression.
const maxPattern = 64 << 10

// reModule gives the regular expressions of Go (RE2 syntax), as the rules
// hold them: matched in a time linear in the text.
func (r *run) reModule() *lua.LTable {
	L := r.L
	compile := func(L *lua.LState, n int) *regexp.Regexp {
		s := L.CheckString(n)
		if len(s) > maxPattern {
			L.ArgError(n, "regular expression too long")
		}
		re, err := regexp.Compile(s)
		if err != nil {
			L.ArgError(n, err.Error())
		}
		return re
	}
	object := func(L *lua.LState, re *regexp.Regexp) *lua.LTable {
		// methods called re:match(s), the receiver ignored
		return L.SetFuncs(L.NewTable(), map[string]lua.LGFunction{
			"match": func(L *lua.LState) int {
				L.Push(lua.LBool(re.MatchString(L.CheckString(2))))
				return 1
			},
			"find": func(L *lua.LState) int {
				m := re.FindStringSubmatch(L.CheckString(2))
				if m == nil {
					L.Push(lua.LNil)
					return 1
				}
				L.Push(ToLua(L, stringsAny(m)))
				return 1
			},
			"find_all": func(L *lua.LState) int {
				L.Push(ToLua(L, stringsAny(re.FindAllString(L.CheckString(2), -1))))
				return 1
			},
			"replace_all": func(L *lua.LState) int {
				L.Push(lua.LString(re.ReplaceAllString(L.CheckString(2), L.CheckString(3))))
				return 1
			},
			"pattern": func(L *lua.LState) int {
				L.Push(lua.LString(re.String()))
				return 1
			},
		})
	}
	return L.SetFuncs(L.NewTable(), map[string]lua.LGFunction{
		// re.compile(pattern): an object with match(s), find(s) (the
		// match and its groups, or nil), find_all(s), replace_all(s,
		// template) ($1, ${name}), or nil and the error
		"compile": func(L *lua.LState) int {
			s := L.CheckString(1)
			if len(s) > maxPattern {
				return pushErr(L, fmt.Errorf("regular expression too long"))
			}
			re, err := regexp.Compile(s)
			if err != nil {
				return pushErr(L, err)
			}
			L.Push(object(L, re))
			return 1
		},
		// re.match(pattern, s): whether s matches; an invalid pattern
		// raises an error
		"match": func(L *lua.LState) int {
			L.Push(lua.LBool(compile(L, 1).MatchString(L.CheckString(2))))
			return 1
		},
		// re.quote(s): the pattern matching s literally
		"quote": func(L *lua.LState) int {
			L.Push(lua.LString(regexp.QuoteMeta(L.CheckString(1))))
			return 1
		},
	})
}
