package compobj

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"testing/fstest"

	lua "github.com/yuin/gopher-lua"
)

// ErrInvalidRule tells a rule its class refuses, or a class that is not one
// of the engine.
var ErrInvalidRule = errors.New("invalid rule")

// tryPrefix is the prefix the value of a rule is set under on the mock host
// it is validated on.
const tryPrefix = "OSVC_COMP_TRY_RULE"

// ClassesFS returns the classes a node gets from the collector: the builtin
// ones, then those of the collector, custom by name as the modules
// repository holds them, an archive brings (Usable).
func ClassesFS(custom map[string][]byte) fs.FS {
	usable, _ := Usable(custom)
	if len(usable) == 0 {
		return Builtin
	}
	m := fstest.MapFS{}
	for name := range usable {
		m[name+".lua"] = &fstest.MapFile{Data: custom[name], Mode: 0o644}
	}
	return Layered(Builtin, m)
}

// ValidateRule validates the rules of a variable value of the class, as a
// node reads them from the environment (Rules), by the validate function of
// the class, on a mock host: nil, or why the class refuses them, an
// ErrInvalidRule. A class with no validate function accepts any rule.
//
// The class is found in classes by its name or an alias; the chunk runs
// LoadTimeout at most, validate included.
func ValidateRule(classes fs.FS, class, value string) error {
	ctx, cancel := context.WithTimeout(context.Background(), LoadTimeout)
	defer cancel()
	h := NewMockHost()
	h.Env[tryPrefix] = value
	e := &Engine{Host: h, Classes: classes}
	name, src, err := e.source(class)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrInvalidRule, err)
	}
	r := e.newRun(ctx, false)
	defer r.close()
	obj, err := r.load(name, src)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrInvalidRule, err)
	}
	fn, ok := obj.RawGetString("validate").(*lua.LFunction)
	if !ok {
		return nil
	}
	var msgs []string
	for _, rule := range Rules(h, tryPrefix) {
		if msg := r.validate(fn, rule); msg != "" {
			msgs = append(msgs, fmt.Sprintf("invalid rule %s: %s", ruleString(rule), msg))
		}
	}
	if len(msgs) > 0 {
		return fmt.Errorf("%w: %s", ErrInvalidRule, strings.Join(msgs, "; "))
	}
	return nil
}
