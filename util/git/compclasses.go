package git

import (
	"errors"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The compliance classes of the collector, Lua chunks its class editor
// writes, live in the modules repository under ClassesDir, one file a
// class, <name>.lua: the archive of the modules of an om3 agent brings them
// next to the engine running them. What a class may hold is the business of
// the compobj package; this file stores them.

// ClassesDir is where the classes of the collector are in the tree, the
// same as compobj.ClassesDir.
const ClassesDir = "com.opensvc/classes"

// MaxClassSize is the largest class, in bytes.
const MaxClassSize = 256 << 10

var (
	// ErrClassNotFound tells no class of the collector has that name.
	ErrClassNotFound = errors.New("compliance class not found")
	// ErrClassExists tells a class of that name is there already.
	ErrClassExists = errors.New("a compliance class of that name exists")
	// ErrClassStale tells the class changed since the revision a change was
	// made from.
	ErrClassStale = errors.New("the compliance class changed meanwhile")
)

var className = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// Class is a class of the collector.
type Class struct {
	Name    string        `json:"name"`
	Changed *ModuleCommit `json:"changed,omitempty"`
}

// ClassDetail is a class with its source and its history.
type ClassDetail struct {
	Class
	Source []byte
	// Revision is the last commit that changed it: the base of a change.
	Revision string
	History  []ModuleCommit
}

func classPath(name string) string { return ClassesDir + "/" + name + ".lua" }

// classesAt returns the paths of the classes at the commit head, by name.
func (m CompModules) classesAt(head string) (map[string]treeEntry, error) {
	l := map[string]treeEntry{}
	if head == "" {
		return l, nil
	}
	entries, err := m.lsTree(head, false, ClassesDir+"/")
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name, ok := strings.CutSuffix(path.Base(e.path), ".lua")
		if e.kind != "blob" || !ok || !className.MatchString(name) {
			continue
		}
		l[name] = e
	}
	return l, nil
}

func (m CompModules) history(head, p string, n int) ([]ModuleCommit, error) {
	out, err := m.git(nil, nil, "log", "-n", strconv.Itoa(n), "--format=%H%x00%an <%ae>%x00%aI%x00%s", head, "--", p)
	if err != nil {
		return nil, err
	}
	l := []ModuleCommit{}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		fields := strings.SplitN(line, "\x00", 4)
		if len(fields) == 4 {
			l = append(l, ModuleCommit{ID: fields[0], Author: fields[1], Date: fields[2], Subject: fields[3]})
		}
	}
	return l, nil
}

// Classes returns the classes of the collector, by name.
func (m CompModules) Classes() ([]Class, error) {
	head, err := m.head()
	if err != nil {
		return nil, err
	}
	entries, err := m.classesAt(head)
	if err != nil {
		return nil, err
	}
	l := make([]Class, 0, len(entries))
	for name, e := range entries {
		c := Class{Name: name}
		if h, err := m.history(head, e.path, 1); err != nil {
			return nil, err
		} else if len(h) > 0 {
			c.Changed = &h[0]
		}
		l = append(l, c)
	}
	sort.Slice(l, func(i, j int) bool { return l[i].Name < l[j].Name })
	return l, nil
}

// ClassSources returns the sources of the classes of the collector at the
// commit (the head when ""), by name: what the archive of that commit
// brings.
func (m CompModules) ClassSources(commit string) (map[string][]byte, error) {
	if commit == "" {
		var err error
		if commit, err = m.head(); err != nil {
			return nil, err
		}
	}
	entries, err := m.classesAt(commit)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]byte, len(entries))
	for name, e := range entries {
		b, err := m.git(nil, nil, "cat-file", "blob", e.oid)
		if err != nil {
			return nil, err
		}
		out[name] = []byte(b)
	}
	return out, nil
}

// Class returns the class of the collector of that name, with its last 100
// commits.
func (m CompModules) Class(name string) (*ClassDetail, error) {
	head, err := m.head()
	if err != nil {
		return nil, err
	}
	entries, err := m.classesAt(head)
	if err != nil {
		return nil, err
	}
	e, ok := entries[name]
	if !ok {
		return nil, ErrClassNotFound
	}
	src, err := m.git(nil, nil, "cat-file", "blob", e.oid)
	if err != nil {
		return nil, err
	}
	d := &ClassDetail{Class: Class{Name: name}, Source: []byte(src)}
	if d.History, err = m.history(head, e.path, 100); err != nil {
		return nil, err
	}
	if len(d.History) > 0 {
		d.Changed = &d.History[0]
		d.Revision = d.History[0].ID
	}
	return d, nil
}

// ClassCheck checks a class about to be written, given the sources of the
// other classes of the collector, by name: the class written is refused
// with the error it returns.
type ClassCheck func(others map[string][]byte) error

// PutClass writes the class of the collector name, created when base is ""
// (refused with ErrClassExists if there), replaced otherwise when it last
// changed at base (refused with ErrClassStale if not). check runs on the
// state the class is written over, the write serialized: two classes
// claiming the same alias at once are not both written.
func (m CompModules) PutClass(name, base string, src []byte, author, message string, check ClassCheck) (*ClassDetail, error) {
	if !className.MatchString(name) {
		return nil, invalidf("invalid class name %q", name)
	}
	if len(src) > MaxClassSize {
		return nil, invalidf("the class is larger than the %d bytes allowed", MaxClassSize)
	}
	if err := m.writeClass(name, base, src, author, message, check); err != nil {
		return nil, err
	}
	return m.Class(name)
}

func (m CompModules) writeClass(name, base string, src []byte, author, message string, check ClassCheck) error {
	compModulesWrite.Lock()
	defer compModulesWrite.Unlock()
	if err := m.init(); err != nil {
		return err
	}
	head, err := m.head()
	if err != nil {
		return err
	}
	if err := m.classBase(head, name, base); err != nil {
		return err
	}
	if check != nil {
		others, err := m.ClassSources(head)
		if err != nil {
			return err
		}
		delete(others, name)
		if err := check(others); err != nil {
			return err
		}
	}
	if base != "" {
		if old, err := m.git(nil, nil, "cat-file", "blob", head+":"+classPath(name)); err == nil && old == string(src) {
			return nil
		}
	}
	return m.commit(head, map[string]ModuleBlob{classPath(name): {Content: src}}, nil, author, message)
}

// classBase checks the class is at base: absent for a creation, last
// changed at base otherwise.
func (m CompModules) classBase(head, name, base string) error {
	entries, err := m.classesAt(head)
	if err != nil {
		return err
	}
	_, exists := entries[name]
	switch {
	case base == "" && exists:
		return ErrClassExists
	case base == "":
		return nil
	case !exists:
		return ErrClassNotFound
	}
	h, err := m.history(head, classPath(name), 1)
	if err != nil {
		return err
	}
	if len(h) == 0 || h[0].ID != base {
		return ErrClassStale
	}
	return nil
}

// DeleteClass removes the class of the collector name, last changed at base.
func (m CompModules) DeleteClass(name, base, author, message string) error {
	if base == "" {
		return ErrClassStale
	}
	compModulesWrite.Lock()
	defer compModulesWrite.Unlock()
	head, err := m.head()
	if err != nil {
		return err
	}
	if head == "" {
		return ErrClassNotFound
	}
	if err := m.classBase(head, name, base); err != nil {
		return err
	}
	return m.commit(head, nil, []string{classPath(name)}, author, message)
}
