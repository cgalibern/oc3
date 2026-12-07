// Package compobj runs the compliance objects: classes written in Lua, which
// check and fix a part of a node (a file, a user, a kernel parameter...) by
// the rules of the collector.
//
// A class is a Lua chunk returning a table:
//
//	return {
//	  class = "sysctl",               -- the name the rules use
//	  prefix = "OSVC_COMP_SYSCTL_",   -- the default prefix of the rules
//	  description = "...",
//	  example = { ... },              -- an example rule
//	  form = { ... },                 -- the inputs of a rule in the designer
//	  check = function(rule) ... return OK end,    -- OK, NOK or NA
//	  fixable = function(rule) ... end,            -- optional
//	  fix = function(rule) ... end,                -- optional
//	  validate = function(rule) ... end,  -- optional: nil, or why the rule
//	                                      -- is invalid; one invalid rule and
//	                                      -- none runs
//	  finish = function(action) ... end,  -- optional: after all the rules,
//	                                      -- as a reload; its exit code merged
//	  tests = { ... },                -- run on a mock host, see RunTests
//	}
//
// A class reaches the system through the modules of the engine only (fs,
// cmd, sys, http, tls, json, re, log, and the libraries of require): no io, os
// nor load.
//
// validate is called on every rule, in their order, before any check or
// fix, in the Lua state the rules then run in: a class may gather there
// what concerns several rules, as the accounts a set of rules names. A check or a fixable run changes nothing: the primitives that
// change the system (fs.write, cmd.change, sys.signal...) raise an error
// then, whatever the class does.
package compobj

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	lua "github.com/yuin/gopher-lua"
)

// The exit codes of a run, as the agents read them.
const (
	ExitOK  = 0
	ExitNOK = 1
	ExitNA  = 2
)

// Actions a class runs.
const (
	ActionCheck   = "check"
	ActionFixable = "fixable"
	ActionFix     = "fix"
)

// APILevel is the version of the modules the engine gives the classes; a
// class asking more (api = n) is refused.
const APILevel = 2

type (
	// Engine runs the classes of Classes on Host.
	Engine struct {
		Host Host
		// Classes holds the classes, <class>.lua, and the libraries a
		// class requires, lib/<name>.lua.
		Classes fs.FS
		Out     io.Writer
		Err     io.Writer
	}

	// Info is what a class says of itself.
	Info struct {
		Class       string   `json:"class"`
		Aliases     []string `json:"aliases,omitempty"`
		Prefix      string   `json:"prefix"`
		Description string   `json:"description"`
		Example     any      `json:"example,omitempty"`
		Form        any      `json:"form,omitempty"`
		Fixable     bool     `json:"fixable"`
	}

	// run is a class loaded in a Lua state, for one action.
	run struct {
		e         *Engine
		L         *lua.LState
		ctx       context.Context
		canChange bool
		libs      map[string]lua.LValue
	}
)

var (
	className = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	envRef    = regexp.MustCompile(`%%ENV:([A-Za-z_][A-Za-z0-9_]*)%%`)
)

// ValidClassName tells a name a class or a library may have.
func ValidClassName(s string) bool { return className.MatchString(s) }

// MergeExitCodes merges the exit codes of two rules: a NOK wins, then an OK.
func MergeExitCodes(a, b int) int {
	switch {
	case a == ExitNOK || b == ExitNOK:
		return ExitNOK
	case a == ExitOK || b == ExitOK:
		return ExitOK
	case a == ExitNA && b == ExitNA:
		return ExitNA
	}
	return ExitNOK
}

func (e *Engine) out() io.Writer {
	if e.Out == nil {
		return io.Discard
	}
	return e.Out
}

func (e *Engine) err() io.Writer {
	if e.Err == nil {
		return io.Discard
	}
	return e.Err
}

// newRun returns a sandboxed state: the base, table, string and math
// libraries, the modules of the engine, no access to anything else.
func (e *Engine) newRun(ctx context.Context, canChange bool) *run {
	L := lua.NewState(lua.Options{SkipOpenLibs: true, CallStackSize: 1024})
	for _, lib := range []struct {
		name string
		fn   lua.LGFunction
	}{
		{lua.BaseLibName, lua.OpenBase},
		{lua.TabLibName, lua.OpenTable},
		{lua.StringLibName, lua.OpenString},
		{lua.MathLibName, lua.OpenMath},
	} {
		L.Push(L.NewFunction(lib.fn))
		L.Push(lua.LString(lib.name))
		L.Call(1, 0)
	}
	for _, name := range []string{"dofile", "loadfile", "load", "loadstring", "module", "collectgarbage"} {
		L.SetGlobal(name, lua.LNil)
	}
	if s, ok := L.GetGlobal("string").(*lua.LTable); ok {
		s.RawSetString("dump", lua.LNil)
	}
	L.SetContext(ctx)
	r := &run{e: e, L: L, ctx: ctx, canChange: canChange, libs: map[string]lua.LValue{}}
	L.SetGlobal("OK", lua.LNumber(ExitOK))
	L.SetGlobal("NOK", lua.LNumber(ExitNOK))
	L.SetGlobal("NA", lua.LNumber(ExitNA))
	L.SetGlobal("API", lua.LNumber(APILevel))
	L.SetGlobal("log", r.logModule())
	L.SetGlobal("print", L.NewFunction(func(L *lua.LState) int {
		parts := make([]string, 0, L.GetTop())
		for i := 1; i <= L.GetTop(); i++ {
			parts = append(parts, L.ToStringMeta(L.Get(i)).String())
		}
		fmt.Fprintln(e.out(), strings.Join(parts, "\t"))
		return 0
	}))
	L.SetGlobal("fs", r.fsModule())
	L.SetGlobal("cmd", r.cmdModule())
	L.SetGlobal("sys", r.sysModule())
	L.SetGlobal("http", r.httpModule())
	L.SetGlobal("json", r.jsonModule())
	L.SetGlobal("re", r.reModule())
	L.SetGlobal("tls", r.tlsModule())
	L.SetGlobal("require", L.NewFunction(r.require))
	return r
}

func (r *run) close() { r.L.Close() }

// refuseChange raises an error in a check or a fixable run.
func (r *run) refuseChange(what string) {
	if !r.canChange {
		r.L.RaiseError("%s refused: a check changes nothing", what)
	}
}

// require returns the library lib/<name>.lua, loaded once a run.
func (r *run) require(L *lua.LState) int {
	name := L.CheckString(1)
	if v, ok := r.libs[name]; ok {
		L.Push(v)
		return 1
	}
	if !ValidClassName(name) {
		L.ArgError(1, "invalid library name")
	}
	src, err := fs.ReadFile(r.e.Classes, path.Join("lib", name+".lua"))
	if err != nil {
		L.RaiseError("library %s not found", name)
	}
	fn, err := compile(L, strings.NewReader(string(src)), "lib/"+name+".lua")
	if err != nil {
		L.RaiseError("%s", err)
	}
	L.Push(fn)
	L.Call(0, 1)
	v := L.Get(-1)
	if v == lua.LNil {
		v = lua.LTrue
	}
	r.libs[name] = v
	return 1
}

// source returns the chunk of the class, found by its name or an alias.
func (e *Engine) source(class string) (string, []byte, error) {
	if !ValidClassName(class) {
		return "", nil, fmt.Errorf("invalid class name %q", class)
	}
	name := class + ".lua"
	if b, err := fs.ReadFile(e.Classes, name); err == nil {
		return name, b, nil
	}
	// an alias: the class declaring it
	names, _ := fs.Glob(e.Classes, "*.lua")
	for _, n := range names {
		b, err := fs.ReadFile(e.Classes, n)
		if err != nil || !strings.Contains(string(b), `"`+class+`"`) {
			continue
		}
		i, err := Load(n, b, e.Classes)
		if err != nil {
			continue
		}
		for _, a := range i.Aliases {
			if a == class {
				return n, b, nil
			}
		}
	}
	return "", nil, fmt.Errorf("compliance class %s not found", class)
}

// load runs the chunk of a class and checks the table it returns.
func (r *run) load(name string, src []byte) (*lua.LTable, error) {
	L := r.L
	fn, err := compile(L, strings.NewReader(string(src)), name)
	if err != nil {
		return nil, err
	}
	L.Push(fn)
	if err := L.PCall(0, 1, nil); err != nil {
		return nil, err
	}
	obj, ok := L.Get(-1).(*lua.LTable)
	L.Pop(1)
	if !ok {
		return nil, fmt.Errorf("%s returns no class table", name)
	}
	if api, ok := obj.RawGetString("api").(lua.LNumber); ok && int(api) > APILevel {
		return nil, fmt.Errorf("%s needs the api %d, the engine gives %d", name, int(api), APILevel)
	}
	class, ok := obj.RawGetString("class").(lua.LString)
	if !ok || !ValidClassName(string(class)) {
		return nil, fmt.Errorf("%s: the class has no valid name", name)
	}
	if string(class)+".lua" != path.Base(name) {
		return nil, fmt.Errorf("%s: the class is named %s, its file must be %s.lua", name, class, class)
	}
	if _, ok := obj.RawGetString("prefix").(lua.LString); !ok {
		return nil, fmt.Errorf("%s: the class has no prefix", name)
	}
	if _, ok := obj.RawGetString("check").(*lua.LFunction); !ok {
		return nil, fmt.Errorf("%s: the class has no check function", name)
	}
	for _, f := range []string{ActionFixable, ActionFix} {
		if v := obj.RawGetString(f); v != lua.LNil {
			if _, ok := v.(*lua.LFunction); !ok {
				return nil, fmt.Errorf("%s: %s is not a function", name, f)
			}
		}
	}
	return obj, nil
}

// LoadTimeout bounds the load of a class by the collector: its chunk runs,
// and a class written there may loop.
const LoadTimeout = 5 * time.Second

// Load compiles a class and returns what it says of itself: the check of
// a class saved in the collector. The chunk runs LoadTimeout at most.
func Load(name string, src []byte, libs fs.FS) (*Info, error) {
	ctx, cancel := context.WithTimeout(context.Background(), LoadTimeout)
	defer cancel()
	e := &Engine{Host: NewMockHost(), Classes: libs}
	r := e.newRun(ctx, false)
	defer r.close()
	obj, err := r.load(name, src)
	if err != nil {
		return nil, err
	}
	return infoOf(obj), nil
}

func infoOf(obj *lua.LTable) *Info {
	i := &Info{
		Class:       obj.RawGetString("class").String(),
		Prefix:      obj.RawGetString("prefix").String(),
		Description: luaString(obj.RawGetString("description")),
		Example:     FromLua(obj.RawGetString("example")),
		Form:        FromLua(obj.RawGetString("form")),
		Fixable:     obj.RawGetString(ActionFix) != lua.LNil,
	}
	if l, ok := obj.RawGetString("aliases").(*lua.LTable); ok {
		l.ForEach(func(_, v lua.LValue) { i.Aliases = append(i.Aliases, v.String()) })
	}
	return i
}

func luaString(v lua.LValue) string {
	if s, ok := v.(lua.LString); ok {
		return string(s)
	}
	return ""
}

// Info returns what a class of the engine says of itself.
func (e *Engine) Info(class string) (*Info, error) {
	name, src, err := e.source(class)
	if err != nil {
		return nil, err
	}
	r := e.newRun(context.Background(), false)
	defer r.close()
	obj, err := r.load(name, src)
	if err != nil {
		return nil, err
	}
	return infoOf(obj), nil
}

// List returns the names of the classes of the engine.
func (e *Engine) List() ([]string, error) {
	names, err := fs.Glob(e.Classes, "*.lua")
	if err != nil {
		return nil, err
	}
	l := make([]string, 0, len(names))
	for _, n := range names {
		l = append(l, strings.TrimSuffix(n, ".lua"))
	}
	sort.Strings(l)
	return l, nil
}

// Rules returns the rules of the environment variables of the prefix, in
// the order of their names, the wildcards replaced. A variable holds a
// rule, or a list of rules; a value that is no JSON is a rule as a string.
//
// A prefix naming a variable is that variable alone: the agent runs a
// variable of a ruleset giving its name as the prefix, and a variable whose
// name extends it (sshd_settings and sshd_settings_dropin, kmod_hfs and
// kmod_hfsplus) is another rule, maybe of another class.
func Rules(h Host, prefix string) []any {
	var names []string
	for _, kv := range h.Environ() {
		k, _, _ := strings.Cut(kv, "=")
		if k == prefix {
			names = []string{k}
			break
		}
		if strings.HasPrefix(k, prefix) {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	hostname := h.Hostname()
	short, _, _ := strings.Cut(hostname, ".")
	var l []any
	for _, k := range names {
		s, _ := h.Getenv(k)
		s = strings.ReplaceAll(s, "%%HOSTNAME%%", hostname)
		s = strings.ReplaceAll(s, "%%SHORT_HOSTNAME%%", short)
		s = envRef.ReplaceAllStringFunc(s, func(m string) string {
			v, _ := h.Getenv(envRef.FindStringSubmatch(m)[1])
			return v
		})
		var v any
		if err := json.Unmarshal([]byte(s), &v); err != nil {
			l = append(l, s)
			continue
		}
		if list, ok := v.([]any); ok {
			l = append(l, list...)
		} else {
			l = append(l, v)
		}
	}
	return l
}

// Run runs the action of the class on each rule, the rules of the
// environment variables of the prefix when rules is nil, and returns the
// merged exit code: NA with no rule.
func (e *Engine) Run(ctx context.Context, class, prefix, action string, rules []any) int {
	switch action {
	case ActionCheck, ActionFixable, ActionFix:
	default:
		fmt.Fprintf(e.err(), "unsupported action %q: check, fixable or fix\n", action)
		return ExitNOK
	}
	name, src, err := e.source(class)
	if err != nil {
		fmt.Fprintln(e.err(), err)
		return ExitNOK
	}
	return e.runSource(ctx, name, src, prefix, action, rules)
}

// runSource runs the action of the class of the chunk src, see Run.
func (e *Engine) runSource(ctx context.Context, name string, src []byte, prefix, action string, rules []any) int {
	switch action {
	case ActionCheck, ActionFixable, ActionFix:
	default:
		fmt.Fprintf(e.err(), "unsupported action %q: check, fixable or fix\n", action)
		return ExitNOK
	}
	r := e.newRun(ctx, action == ActionFix)
	defer r.close()
	obj, err := r.load(name, src)
	if err != nil {
		fmt.Fprintln(e.err(), err)
		return ExitNOK
	}
	if prefix == "" {
		prefix = obj.RawGetString("prefix").String()
	}
	if rules == nil {
		rules = Rules(e.Host, prefix)
	}
	if len(rules) == 0 {
		fmt.Fprintf(e.out(), "no rule of prefix %s\n", prefix)
		return ExitNA
	}
	if fn, ok := obj.RawGetString("validate").(*lua.LFunction); ok {
		invalid := false
		for _, rule := range rules {
			if msg := r.validate(fn, rule); msg != "" {
				fmt.Fprintf(e.err(), "invalid rule %s: %s\n", ruleString(rule), msg)
				invalid = true
			}
		}
		if invalid {
			return ExitNOK
		}
	}
	ret := ExitNA
	for _, rule := range rules {
		ret = MergeExitCodes(ret, r.runRule(obj, action, rule))
	}
	if action == ActionFix {
		defer e.purgeBackups()
	}
	if fn, ok := obj.RawGetString("finish").(*lua.LFunction); ok {
		if err := r.L.CallByParam(lua.P{Fn: fn, NRet: 1, Protect: true}, lua.LString(action)); err != nil {
			fmt.Fprintln(e.err(), luaErrorMessage(err))
			return ExitNOK
		}
		v := r.L.Get(-1)
		r.L.Pop(1)
		if n, ok := v.(lua.LNumber); ok {
			ret = MergeExitCodes(ret, int(n))
		}
	}
	return ret
}

// validate returns why the class refuses the rule, "" for a valid one. All
// the rules are valid or none runs, as a rule set half applied is worse
// than none.
func (r *run) validate(fn *lua.LFunction, rule any) string {
	if err := r.L.CallByParam(lua.P{Fn: fn, NRet: 1, Protect: true}, ToLua(r.L, rule)); err != nil {
		return luaErrorMessage(err)
	}
	v := r.L.Get(-1)
	r.L.Pop(1)
	if v == lua.LNil || v == lua.LTrue {
		return ""
	}
	return v.String()
}

func ruleString(rule any) string {
	b, err := json.Marshal(rule)
	if err != nil {
		return fmt.Sprint(rule)
	}
	return string(b)
}

// runRule calls the function of the action with the rule. A class with no
// fix is not fixable; an error of the class is a NOK.
func (r *run) runRule(obj *lua.LTable, action string, rule any) int {
	L := r.L
	fn := obj.RawGetString(action)
	if fn == lua.LNil {
		switch action {
		case ActionFixable:
			if obj.RawGetString(ActionFix) == lua.LNil {
				fmt.Fprintf(r.e.err(), "%s is not fixable\n", obj.RawGetString("class"))
				return ExitNOK
			}
			return ExitOK
		default:
			fmt.Fprintf(r.e.err(), "%s is not fixable\n", obj.RawGetString("class"))
			return ExitNOK
		}
	}
	if err := L.CallByParam(lua.P{Fn: fn, NRet: 1, Protect: true}, ToLua(L, rule)); err != nil {
		fmt.Fprintln(r.e.err(), luaErrorMessage(err))
		return ExitNOK
	}
	ret := L.Get(-1)
	L.Pop(1)
	switch v := ret.(type) {
	case lua.LNumber:
		switch int(v) {
		case ExitOK, ExitNOK, ExitNA:
			return int(v)
		}
	case *lua.LNilType:
		return ExitOK
	}
	fmt.Fprintf(r.e.err(), "%s returned %s, not OK, NOK nor NA\n", action, ret)
	return ExitNOK
}

// luaErrorMessage returns the message of a Lua error, without the stack.
func luaErrorMessage(err error) string {
	if le, ok := err.(*lua.ApiError); ok {
		return le.Object.String()
	}
	return err.Error()
}

// BackupRetention is how long the backups the fixes make stay.
const BackupRetention = 7 * 24 * time.Hour

// purgeBackups removes the backups of the sessions older than
// BackupRetention, $OSVC_PATH_VAR/compliance_backup/<session>, as the
// classes leave a copy of a file they replace there.
func (e *Engine) purgeBackups() {
	v, ok := e.Host.Getenv("OSVC_PATH_VAR")
	if !ok || v == "" {
		return
	}
	dirs, err := e.Host.Glob(path.Join(v, "compliance_backup", "*"))
	if err != nil {
		return
	}
	threshold := e.Host.Now().Add(-BackupRetention)
	for _, dir := range dirs {
		fi, err := e.Host.Lstat(dir)
		if err != nil || fi.Type != "dir" || fi.MTime.After(threshold) {
			continue
		}
		if err := e.Host.RemoveAll(dir); err != nil {
			fmt.Fprintf(e.err(), "remove the old backup %s: %s\n", dir, err)
		}
	}
}
