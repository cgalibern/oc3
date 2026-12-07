// compobj runs the compliance objects of the collector on a node.
//
// The agent runs a class through a symlink named after it, next to compobj:
//
//	<class> [PREFIX] check|fixable|fix
//
// and compobj itself takes:
//
//	compobj run <class> [PREFIX] check|fixable|fix
//	compobj list                  the classes
//	compobj info <class>          what a class says of itself, as JSON
//	compobj test [<class>...]     run the tests of the classes on mock hosts
//	compobj install <dir>         one symlink a class and alias in dir
//
// The classes are those built in compobj, and the ones of the collector in
// the classes directory next to compobj, which never replace a builtin one.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/opensvc/oc3/compobj"
)

func usage() int {
	fmt.Fprint(os.Stderr, `usage:
  <class> [PREFIX] check|fixable|fix   through a symlink named after the class
  compobj run <class> [PREFIX] check|fixable|fix
  compobj list
  compobj info <class>
  compobj test [<class>...]
  compobj install <dir>
`)
	return 1
}

func engine() *compobj.Engine {
	dir := "."
	if self, err := os.Executable(); err == nil {
		if resolved, err := filepath.EvalSymlinks(self); err == nil {
			self = resolved
		}
		dir = filepath.Dir(self)
	}
	return &compobj.Engine{
		Host:    compobj.OSHost{},
		Classes: compobj.Layered(compobj.Builtin, compobj.DirFS(filepath.Join(dir, "classes"))),
		Out:     os.Stdout,
		Err:     os.Stderr,
	}
}

func run(class string, args []string) int {
	var prefix, action string
	switch len(args) {
	case 1:
		action = args[0]
	case 2:
		prefix, action = args[0], args[1]
	default:
		return usage()
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	return engine().Run(ctx, class, prefix, action, nil)
}

func list() int {
	names, err := engine().List()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Println(strings.Join(names, "\n"))
	return 0
}

func info(class string) int {
	i, err := engine().Info(class)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	b, _ := json.MarshalIndent(i, "", "  ")
	fmt.Println(string(b))
	return 0
}

func test(classes []string) int {
	e := engine()
	if len(classes) == 0 {
		var err error
		if classes, err = e.List(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	failed := 0
	for _, class := range classes {
		src, err := fs.ReadFile(e.Classes, class+".lua")
		if err != nil {
			fmt.Printf("FAIL %s: %s\n", class, err)
			failed++
			continue
		}
		results, err := compobj.RunTests(context.Background(), class+".lua", src, e.Classes)
		if err != nil {
			fmt.Printf("FAIL %s: %s\n", class, err)
			failed++
			continue
		}
		for _, r := range results {
			if r.OK {
				fmt.Printf("ok   %s: %s\n", class, r.Name)
				continue
			}
			failed++
			fmt.Printf("FAIL %s: %s\n", class, r.Name)
			for _, f := range r.Failures {
				fmt.Printf("     %s\n", strings.ReplaceAll(f, "\n", "\n     "))
			}
			if r.Output != "" {
				fmt.Printf("     output:\n       %s\n", strings.ReplaceAll(strings.TrimRight(r.Output, "\n"), "\n", "\n       "))
			}
		}
	}
	if failed > 0 {
		return 1
	}
	return 0
}

func install(dir string) int {
	self, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	// relative, as in the archive of the collector: the links follow the
	// directory moved or mounted elsewhere
	target := self
	if abs, err := filepath.Abs(dir); err == nil {
		if rel, err := filepath.Rel(abs, self); err == nil {
			target = rel
		}
	}
	e := engine()
	names, err := e.List()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	for _, class := range names {
		i, err := e.Info(class)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
		for _, n := range append([]string{i.Class}, i.Aliases...) {
			link := filepath.Join(dir, n)
			_ = os.Remove(link)
			if err := os.Symlink(target, link); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 1
			}
			fmt.Println("symlink", link)
		}
	}
	return 0
}

func main() {
	name := filepath.Base(os.Args[0])
	args := os.Args[1:]
	if !strings.HasPrefix(name, "compobj") {
		os.Exit(run(name, args))
	}
	if len(args) == 0 {
		os.Exit(usage())
	}
	switch args[0] {
	case "run":
		if len(args) < 3 {
			os.Exit(usage())
		}
		os.Exit(run(args[1], args[2:]))
	case "list":
		os.Exit(list())
	case "info":
		if len(args) != 2 {
			os.Exit(usage())
		}
		os.Exit(info(args[1]))
	case "test":
		os.Exit(test(args[1:]))
	case "install":
		if len(args) != 2 {
			os.Exit(usage())
		}
		os.Exit(install(args[1]))
	}
	os.Exit(usage())
}
