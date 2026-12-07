package compobj

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// The classes of the collector, written in its class editor, complete the
// builtin ones: they live in the modules repository, under ClassesDir, and
// the archive of a platform brings them in com.opensvc/classes/, where
// compobj finds them next to itself. A class of the collector never takes a
// name, or an alias, of a builtin class or of another class of the
// collector: copy a builtin class under another name to change it.

// ClassesDir is the directory of the classes of the collector in the
// modules repository, the archive and next to compobj on the node.
const ClassesDir = ArchiveDir + "/classes"

// ErrInvalidClass tells a class of the collector the rules refuse.
var ErrInvalidClass = errors.New("invalid compliance class")

func invalidClass(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidClass, fmt.Sprintf(format, args...))
}

var (
	builtinNamesOnce sync.Once
	builtinNames     map[string]string
)

// BuiltinNames returns the names of the builtin classes and their aliases,
// each with the class it names.
func BuiltinNames() map[string]string {
	builtinNamesOnce.Do(func() {
		builtinNames = map[string]string{}
		e := &Engine{Host: NewMockHost(), Classes: Builtin}
		names, _ := e.List()
		for _, n := range names {
			builtinNames[n] = n
			if i, err := e.Info(n); err == nil {
				for _, a := range i.Aliases {
					builtinNames[a] = n
				}
			}
		}
	})
	return builtinNames
}

// IsBuiltin tells a name, of a class or an alias, a builtin class has.
func IsBuiltin(name string) bool {
	_, ok := BuiltinNames()[name]
	return ok
}

// CheckClass loads the class name of the collector, its chunk src, among the
// others of the collector (by name, the class itself excluded): what it says
// of itself, or why it is refused. Its tests are not run: see TestClass.
func CheckClass(name string, src []byte, others map[string][]byte) (*Info, error) {
	if !ValidClassName(name) {
		return nil, invalidClass("invalid class name %q: lowercase letters, digits and _, a letter first", name)
	}
	if c, ok := BuiltinNames()[name]; ok {
		return nil, invalidClass("%s is a name of the builtin class %s: copy it under another name", name, c)
	}
	info, err := Load(name+".lua", src, Builtin)
	if err != nil {
		return nil, invalidClass("%s", err)
	}
	taken := map[string]string{}
	for other, b := range others {
		if other == name {
			continue
		}
		taken[other] = other
		if i, err := Load(other+".lua", b, Builtin); err == nil {
			for _, a := range i.Aliases {
				taken[a] = other
			}
		}
	}
	if c, ok := taken[name]; ok {
		return nil, invalidClass("%s is an alias of the class %s", name, c)
	}
	seen := map[string]bool{}
	for _, a := range info.Aliases {
		switch {
		case !ValidClassName(a):
			return nil, invalidClass("invalid alias %q", a)
		case a == name || seen[a]:
			return nil, invalidClass("the alias %s is given twice", a)
		case IsBuiltin(a):
			return nil, invalidClass("the alias %s is a name of the builtin class %s", a, BuiltinNames()[a])
		case taken[a] != "":
			return nil, invalidClass("the alias %s is a name of the class %s", a, taken[a])
		}
		seen[a] = true
	}
	return info, nil
}

// ClassReport is what a class of the collector gives: what it says of
// itself and the results of its tests, or why it does not load.
type ClassReport struct {
	Info  *Info        `json:"info,omitempty"`
	Error string       `json:"error,omitempty"`
	Tests []TestResult `json:"tests"`
}

// OK tells the class loads and passes its tests, one at least.
func (r ClassReport) OK() bool {
	if r.Error != "" || len(r.Tests) == 0 {
		return false
	}
	for _, t := range r.Tests {
		if !t.OK {
			return false
		}
	}
	return true
}

// Failed returns the names of the tests failed.
func (r ClassReport) Failed() []string {
	var l []string
	for _, t := range r.Tests {
		if !t.OK {
			l = append(l, t.Name)
		}
	}
	return l
}

// TestClass checks the class name of the collector, as CheckClass, then runs
// its tests on mock hosts: a class saves when the report is OK.
func TestClass(ctx context.Context, name string, src []byte, others map[string][]byte) ClassReport {
	rep := ClassReport{Tests: []TestResult{}}
	info, err := CheckClass(name, src, others)
	if err != nil {
		rep.Error = strings.TrimPrefix(err.Error(), ErrInvalidClass.Error()+": ")
		return rep
	}
	rep.Info = info
	results, err := RunTests(ctx, name+".lua", src, Builtin)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	rep.Tests = results
	return rep
}

// TestBuiltin runs the tests of the builtin class name, its source src: the
// tests of a class shipped with the collector, run in its class editor.
func TestBuiltin(ctx context.Context, name string, src []byte) ClassReport {
	rep := ClassReport{Tests: []TestResult{}}
	info, err := Load(name+".lua", src, Builtin)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	rep.Info = info
	results, err := RunTests(ctx, name+".lua", src, Builtin)
	if err != nil {
		rep.Error = err.Error()
		return rep
	}
	rep.Tests = results
	return rep
}

// Usable returns the classes of the collector an archive brings: those
// CheckClass accepts, by name, and why each other one is left out. A class
// a newer builtin one names, say, stays in the repository but is not
// shipped.
func Usable(classes map[string][]byte) (map[string]*Info, map[string]string) {
	ok := map[string]*Info{}
	skipped := map[string]string{}
	names := make([]string, 0, len(classes))
	for n := range classes {
		names = append(names, n)
	}
	sort.Strings(names)
	// in the order of their names: of two classes claiming an alias, the
	// first one keeps it
	kept := map[string][]byte{}
	for _, n := range names {
		info, err := CheckClass(n, classes[n], kept)
		if err != nil {
			skipped[n] = strings.TrimPrefix(err.Error(), ErrInvalidClass.Error()+": ")
			continue
		}
		ok[n] = info
		kept[n] = classes[n]
	}
	return ok, skipped
}
