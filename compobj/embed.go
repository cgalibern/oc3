package compobj

import (
	"embed"
	"errors"
	"io/fs"
	"os"
	"sort"
)

//go:embed classes
var builtinFS embed.FS

// Builtin holds the classes and the libraries shipped with the collector,
// <class>.lua and lib/<name>.lua.
var Builtin fs.FS = mustSub(builtinFS, "classes")

func mustSub(f fs.FS, dir string) fs.FS {
	sub, err := fs.Sub(f, dir)
	if err != nil {
		panic(err)
	}
	return sub
}

// Layered returns the classes of builtin, then those of extra a builtin one
// does not name: a class of the collector never replaces a builtin one.
func Layered(builtin, extra fs.FS) fs.FS {
	if extra == nil {
		return builtin
	}
	return layered{builtin, extra}
}

type layered [2]fs.FS

func (l layered) Open(name string) (fs.File, error) {
	f, err := l[0].Open(name)
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return f, err
	}
	return l[1].Open(name)
}

func (l layered) ReadDir(name string) ([]fs.DirEntry, error) {
	seen := map[string]bool{}
	var all []fs.DirEntry
	found := false
	for _, f := range l {
		entries, err := fs.ReadDir(f, name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		found = true
		for _, e := range entries {
			if !seen[e.Name()] {
				seen[e.Name()] = true
				all = append(all, e)
			}
		}
	}
	if !found {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrNotExist}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].Name() < all[j].Name() })
	return all, nil
}

// DirFS returns the classes of a directory, nil when it does not exist.
func DirFS(dir string) fs.FS {
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return nil
	}
	return os.DirFS(dir)
}
