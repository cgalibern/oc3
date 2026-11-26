package git

import (
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strings"
)

// The scripts the script outputs of the forms run, kept in a bare git
// repository of their own: one directory a script, <name>/, holding its
// manifest, manifest.json, and its content, script. A form output names a
// script, maybe at a revision; what a manifest may hold is the business of
// the handlers, this file stores them.

const (
	// FormScriptManifest is the file of the manifest of a script.
	FormScriptManifest = "manifest.json"
	// FormScriptContent is the file of the content of a script.
	FormScriptContent = "script"
	// MaxFormScriptSize is the largest content of a script, in bytes: a
	// static binary fits.
	MaxFormScriptSize = 16 << 20
	// MaxFormScriptManifestSize is the largest manifest, in bytes.
	MaxFormScriptManifestSize = 64 << 10
)

var (
	// ErrFormScriptNotFound tells no script has that name, or not at that
	// revision.
	ErrFormScriptNotFound = errors.New("form script not found")
	// ErrFormScriptExists tells a script of that name is there already.
	ErrFormScriptExists = errors.New("a form script of that name exists")
	// ErrFormScriptStale tells the script changed since the revision a change
	// was made from.
	ErrFormScriptStale = errors.New("the form script changed meanwhile")
)

// formScriptName bounds the names of the scripts: a letter first, no dot, so
// that name@revision reads one way.
var formScriptName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

// formScriptRev is an abbreviated or full commit id.
var formScriptRev = regexp.MustCompile(`^[0-9a-f]{7,40}$`)

// ValidFormScriptName reports whether s may name a script.
func ValidFormScriptName(s string) bool { return formScriptName.MatchString(s) }

// ValidFormScriptRev reports whether s may be the revision of a script.
func ValidFormScriptRev(s string) bool { return formScriptRev.MatchString(s) }

// FormScripts is the repository of the scripts of the forms, Dir.
type FormScripts struct {
	Dir string
}

func (f FormScripts) repo() CompModules { return CompModules{Dir: f.Dir} }

// FormScript is a script, as listed.
type FormScript struct {
	Name     string        `json:"name"`
	Manifest []byte        `json:"-"`
	Changed  *ModuleCommit `json:"changed,omitempty"`
}

// FormScriptDetail is a script with its content, as it is at a commit.
type FormScriptDetail struct {
	FormScript
	Content []byte
	// Commit is the commit read: the head, or the revision asked, resolved.
	Commit string
	// Revision is the last commit that changed it, up to Commit: the base of
	// a change.
	Revision string
	History  []ModuleCommit
}

func formScriptManifestPath(name string) string { return name + "/" + FormScriptManifest }
func formScriptContentPath(name string) string  { return name + "/" + FormScriptContent }

// namesAt returns the scripts of the tree of the commit, by name: the
// directories holding both files.
func (f FormScripts) namesAt(commit string) (map[string]map[string]treeEntry, error) {
	out := map[string]map[string]treeEntry{}
	if commit == "" {
		return out, nil
	}
	entries, err := f.repo().lsTree(commit, true)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		dir, file, ok := strings.Cut(e.path, "/")
		if !ok || e.kind != "blob" || !formScriptName.MatchString(dir) {
			continue
		}
		if file != FormScriptManifest && file != FormScriptContent {
			continue
		}
		if out[dir] == nil {
			out[dir] = map[string]treeEntry{}
		}
		out[dir][file] = e
	}
	for name, files := range out {
		if len(files) != 2 {
			delete(out, name)
		}
	}
	return out, nil
}

// resolve returns the commit of a revision, the head when "".
func (f FormScripts) resolve(rev string) (string, error) {
	r := f.repo()
	if rev == "" {
		return r.head()
	}
	if !formScriptRev.MatchString(rev) {
		return "", ErrFormScriptNotFound
	}
	out, err := r.git(nil, nil, "rev-parse", "--verify", "--quiet", rev+"^{commit}")
	if err != nil {
		return "", ErrFormScriptNotFound
	}
	return strings.TrimSpace(out), nil
}

// List returns the scripts, by name, with their manifest and last change.
func (f FormScripts) List() ([]FormScript, error) {
	r := f.repo()
	head, err := r.head()
	if err != nil {
		return nil, err
	}
	names, err := f.namesAt(head)
	if err != nil {
		return nil, err
	}
	l := make([]FormScript, 0, len(names))
	for name, files := range names {
		manifest, err := r.git(nil, nil, "cat-file", "blob", files[FormScriptManifest].oid)
		if err != nil {
			return nil, err
		}
		s := FormScript{Name: name, Manifest: []byte(manifest)}
		if h, err := r.history(head, name, 1); err != nil {
			return nil, err
		} else if len(h) > 0 {
			s.Changed = &h[0]
		}
		l = append(l, s)
	}
	sort.Slice(l, func(i, j int) bool { return l[i].Name < l[j].Name })
	return l, nil
}

// Get returns the script as it is at the revision, the head when "", with
// its last 100 changes up to it.
func (f FormScripts) Get(name, rev string) (*FormScriptDetail, error) {
	if !formScriptName.MatchString(name) {
		return nil, ErrFormScriptNotFound
	}
	commit, err := f.resolve(rev)
	if err != nil {
		return nil, err
	}
	names, err := f.namesAt(commit)
	if err != nil {
		return nil, err
	}
	files, ok := names[name]
	if !ok {
		return nil, ErrFormScriptNotFound
	}
	r := f.repo()
	manifest, err := r.git(nil, nil, "cat-file", "blob", files[FormScriptManifest].oid)
	if err != nil {
		return nil, err
	}
	content, err := r.git(nil, nil, "cat-file", "blob", files[FormScriptContent].oid)
	if err != nil {
		return nil, err
	}
	d := &FormScriptDetail{FormScript: FormScript{Name: name, Manifest: []byte(manifest)}, Content: []byte(content), Commit: commit}
	if d.History, err = r.history(commit, name, 100); err != nil {
		return nil, err
	}
	if len(d.History) > 0 {
		d.Changed = &d.History[0]
		d.Revision = d.History[0].ID
	}
	return d, nil
}

// base checks the script is at base at the commit head: absent for a
// creation, last changed at base otherwise.
func (f FormScripts) base(head, name, base string) error {
	names, err := f.namesAt(head)
	if err != nil {
		return err
	}
	_, exists := names[name]
	switch {
	case base == "" && exists:
		return ErrFormScriptExists
	case base == "":
		return nil
	case !exists:
		return ErrFormScriptNotFound
	}
	h, err := f.repo().history(head, name, 1)
	if err != nil {
		return err
	}
	if len(h) == 0 || h[0].ID != base {
		return ErrFormScriptStale
	}
	return nil
}

// Put writes the script name, created when base is "" (refused with
// ErrFormScriptExists if there), replaced otherwise when it last changed at
// base (refused with ErrFormScriptStale if not). The manifest is stored
// indented. Nothing changed, no commit.
func (f FormScripts) Put(name, base string, manifest, content []byte, author, message string) (*FormScriptDetail, error) {
	if !formScriptName.MatchString(name) {
		return nil, invalidf("invalid script name %q: a lowercase letter, then lowercase letters, digits, _ or -, 64 at most", name)
	}
	if len(content) > MaxFormScriptSize {
		return nil, invalidf("the script is larger than the %d bytes allowed", MaxFormScriptSize)
	}
	if len(content) == 0 {
		return nil, invalidf("the script is empty")
	}
	if len(manifest) > MaxFormScriptManifestSize {
		return nil, invalidf("the manifest is larger than the %d bytes allowed", MaxFormScriptManifestSize)
	}
	var v any
	if err := json.Unmarshal(manifest, &v); err != nil {
		return nil, invalidf("the manifest is no json: %s", err)
	}
	indented, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	indented = append(indented, '\n')
	if err := f.write(name, base, indented, content, author, message); err != nil {
		return nil, err
	}
	return f.Get(name, "")
}

func (f FormScripts) write(name, base string, manifest, content []byte, author, message string) error {
	compModulesWrite.Lock()
	defer compModulesWrite.Unlock()
	r := f.repo()
	if err := r.init(); err != nil {
		return err
	}
	head, err := r.head()
	if err != nil {
		return err
	}
	if err := f.base(head, name, base); err != nil {
		return err
	}
	if base != "" {
		oldManifest, err1 := r.git(nil, nil, "cat-file", "blob", head+":"+formScriptManifestPath(name))
		oldContent, err2 := r.git(nil, nil, "cat-file", "blob", head+":"+formScriptContentPath(name))
		if err1 == nil && err2 == nil && oldManifest == string(manifest) && oldContent == string(content) {
			return nil
		}
	}
	return r.commit(head, map[string]ModuleBlob{
		formScriptManifestPath(name): {Content: manifest},
		formScriptContentPath(name):  {Content: content, Executable: true},
	}, nil, author, message)
}

// Restore writes the script as it was at the revision rev over its state
// at base, in a new commit: the history keeps every version.
func (f FormScripts) Restore(name, rev, base, author, message string) (*FormScriptDetail, error) {
	old, err := f.Get(name, rev)
	if err != nil {
		return nil, err
	}
	if err := f.write(name, base, old.Manifest, old.Content, author, message); err != nil {
		return nil, err
	}
	return f.Get(name, "")
}

// Delete removes the script name, last changed at base.
func (f FormScripts) Delete(name, base, author, message string) error {
	if base == "" {
		return ErrFormScriptStale
	}
	compModulesWrite.Lock()
	defer compModulesWrite.Unlock()
	r := f.repo()
	head, err := r.head()
	if err != nil {
		return err
	}
	if head == "" {
		return ErrFormScriptNotFound
	}
	if err := f.base(head, name, base); err != nil {
		return err
	}
	return r.commit(head, nil, []string{formScriptManifestPath(name), formScriptContentPath(name)}, author, message)
}
