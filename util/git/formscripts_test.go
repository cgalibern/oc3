package git

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
)

func TestFormScripts(t *testing.T) {
	f := FormScripts{Dir: filepath.Join(t.TempDir(), "form_scripts.git")}
	if l, err := f.List(); err != nil || len(l) != 0 {
		t.Fatalf("empty: %v %v", l, err)
	}
	if _, err := f.Get("hello", ""); !errors.Is(err, ErrFormScriptNotFound) {
		t.Fatalf("get missing: %v", err)
	}
	m1 := []byte(`{"runtime":"sh","description":"say hello"}`)
	d, err := f.Put("hello", "", m1, []byte("#!/bin/sh\necho hello\n"), "Alice <alice@example.com>", "add hello")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(d.Manifest), "\n  \"description\": \"say hello\"") {
		t.Errorf("manifest not indented: %s", d.Manifest)
	}
	if d.Revision == "" || d.Commit != d.Revision || len(d.History) != 1 || d.History[0].Author != "Alice <alice@example.com>" {
		t.Errorf("detail %+v", d)
	}
	first := d.Revision
	if _, err := f.Put("hello", "", m1, []byte("x"), "a", "again"); !errors.Is(err, ErrFormScriptExists) {
		t.Errorf("create twice: %v", err)
	}
	if _, err := f.Put("hello", "0000000", m1, []byte("x"), "a", "stale"); !errors.Is(err, ErrFormScriptStale) {
		t.Errorf("stale base: %v", err)
	}
	// nothing changed: no commit
	if d2, err := f.Put("hello", first, m1, []byte("#!/bin/sh\necho hello\n"), "a", "same"); err != nil || d2.Revision != first {
		t.Errorf("same content: %v %v", d2, err)
	}
	d, err = f.Put("hello", first, m1, []byte("#!/bin/sh\necho bonjour\n"), "Bob <bob@example.com>", "french")
	if err != nil {
		t.Fatal(err)
	}
	second := d.Revision
	if second == first || len(d.History) != 2 {
		t.Errorf("update: %+v", d)
	}
	// at a revision, abbreviated
	old, err := f.Get("hello", first[:8])
	if err != nil || string(old.Content) != "#!/bin/sh\necho hello\n" || old.Revision != first {
		t.Errorf("at first: %v %+v", err, old)
	}
	if _, err := f.Get("hello", "zz"); !errors.Is(err, ErrFormScriptNotFound) {
		t.Errorf("bad revision: %v", err)
	}
	// a second script, binary content
	bin := []byte{0x7f, 'E', 'L', 'F', 0, 1, 2, 0xff}
	if _, err := f.Put("tool", "", []byte(`{"runtime":"binary"}`), bin, "a", "add tool"); err != nil {
		t.Fatal(err)
	}
	if got, _ := f.Get("tool", ""); string(got.Content) != string(bin) {
		t.Errorf("binary content %q", got.Content)
	}
	// hello did not exist at the revision of its creation's parent: tool did not either
	if _, err := f.Get("tool", second); !errors.Is(err, ErrFormScriptNotFound) {
		t.Errorf("tool at an older revision: %v", err)
	}
	l, err := f.List()
	if err != nil || len(l) != 2 || l[0].Name != "hello" || l[1].Name != "tool" || l[0].Changed.ID != second {
		t.Errorf("list %+v %v", l, err)
	}
	// restore the first version: a new commit
	d, err = f.Restore("hello", first, second, "a", "restore")
	if err != nil || string(d.Content) != "#!/bin/sh\necho hello\n" || len(d.History) != 3 {
		t.Errorf("restore %v %+v", err, d)
	}
	if err := f.Delete("hello", second, "a", "rm"); !errors.Is(err, ErrFormScriptStale) {
		t.Errorf("delete stale: %v", err)
	}
	if err := f.Delete("hello", d.Revision, "a", "rm"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Get("hello", ""); !errors.Is(err, ErrFormScriptNotFound) {
		t.Errorf("deleted: %v", err)
	}
	// still readable at an old revision
	if _, err := f.Get("hello", first); err != nil {
		t.Errorf("deleted, at first: %v", err)
	}
	for _, bad := range []string{"Hello", "a.b", "1a", "", strings.Repeat("a", 65)} {
		if _, err := f.Put(bad, "", m1, []byte("x"), "a", "bad"); !errors.Is(err, ErrInvalidModule) {
			t.Errorf("name %q: %v", bad, err)
		}
	}
	if _, err := f.Put("bad", "", []byte("{"), []byte("x"), "a", "bad"); !errors.Is(err, ErrInvalidModule) {
		t.Errorf("manifest no json: %v", err)
	}
	if _, err := f.Put("empty", "", m1, nil, "a", "bad"); !errors.Is(err, ErrInvalidModule) {
		t.Errorf("empty: %v", err)
	}
}
