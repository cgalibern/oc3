package serverhandlers

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
	"github.com/spf13/viper"

	"github.com/opensvc/oc3/formrunner"
	"github.com/opensvc/oc3/util/git"
)

func TestParseFormScriptRef(t *testing.T) {
	for _, c := range []struct {
		ref, name, rev string
		ok             bool
	}{
		{"hello", "hello", "", true},
		{" hello@0123abc ", "hello", "0123abc", true},
		{"hello@0123ab", "", "", false},
		{"hello@main", "", "", false},
		{"Hello", "", "", false},
		{"a.b", "", "", false},
		{"", "", "", false},
	} {
		name, rev, err := parseFormScriptRef(c.ref)
		if (err == nil) != c.ok || name != c.name || rev != c.rev {
			t.Errorf("%q: %q %q %v", c.ref, name, rev, err)
		}
	}
}

func TestFormScriptManifest(t *testing.T) {
	old := viper.Get("server.forms.script_timeout")
	viper.Set("server.forms.script_timeout", "2m")
	t.Cleanup(func() { viper.Set("server.forms.script_timeout", old) })
	if _, err := parseFormScriptManifest([]byte(`{"runtime":"sh","color":"red"}`)); err == nil {
		t.Errorf("an unknown key accepted")
	}
	for _, c := range []struct {
		m  formScriptManifest
		ok bool
	}{
		{formScriptManifest{Runtime: "sh"}, true},
		{formScriptManifest{Runtime: "bash", Timeout: "30s"}, true},
		{formScriptManifest{Runtime: "binary"}, true},
		{formScriptManifest{Runtime: "perl"}, false},
		{formScriptManifest{Runtime: "sh", Timeout: "soon"}, false},
		{formScriptManifest{Runtime: "sh", Timeout: "-1s"}, false},
		{formScriptManifest{Runtime: "sh", Timeout: "3m"}, false},
	} {
		if err := c.m.check((&Api{}).formScriptRuntimeCheck(context.Background())); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.m, err)
		}
	}
	if d := (formScriptManifest{Runtime: "sh", Timeout: "30s"}).timeout(); d != 30*time.Second {
		t.Errorf("own timeout %s", d)
	}
	if d := (formScriptManifest{Runtime: "sh"}).timeout(); d != 2*time.Minute {
		t.Errorf("default timeout %s", d)
	}
}

func TestShebangRuntime(t *testing.T) {
	for _, c := range []struct {
		content, runtime string
	}{
		{"#!/bin/sh\necho", "sh"},
		{"#! /usr/bin/env bash\n", "bash"},
		{"#!/usr/bin/python3 -u\n", "python3"},
		{"#!/usr/bin/env python\n", "python3"},
		{"\x7fELF\x02\x01", "binary"},
		{"#!/usr/bin/perl\n", ""},
		{"echo no shebang\n", ""},
	} {
		got, err := shebangRuntime([]byte(c.content))
		if got != c.runtime || (c.runtime == "") != (err != nil) {
			t.Errorf("%q: %q %v", c.content, got, err)
		}
	}
}

func TestScriptNameOf(t *testing.T) {
	for path, want := range map[string]string{
		"/oc3/uploads/form_scripts/provision.sh": "provision",
		"/oc3/uploads/form_scripts/My Script.py": "my_script",
		"/oc3/uploads/form_scripts/10-vm.sh":     "script_10-vm",
		"/x/__.sh":                               "script_",
	} {
		if got := scriptNameOf(path); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

// A form names a script of the catalog, maybe at a revision: it must be
// there, and not with a Path too.
func TestCheckFormScriptsCatalog(t *testing.T) {
	catalog := func(name, rev string) error {
		if name == "hello" && (rev == "" || rev == "0123abc") {
			return nil
		}
		return git.ErrFormScriptNotFound
	}
	for yaml, want := range map[string]int{
		"Outputs:\n- Dest: script\n  Script: hello\n":                                      0,
		"Outputs:\n- Dest: script\n  Script: hello@0123abc\n":                              0,
		"Outputs:\n- Dest: script\n  Script: hello@fedcba9\n":                              http.StatusBadRequest,
		"Outputs:\n- Dest: script\n  Script: nosuch\n":                                     http.StatusBadRequest,
		"Outputs:\n- Dest: script\n  Script: bad.name\n":                                   http.StatusBadRequest,
		"Outputs:\n- Dest: script\n  Script: hello\n  Path: /oc3/uploads/form_scripts/a\n": http.StatusBadRequest,
	} {
		// a FormsManager may name a script of the catalog
		err := checkFormScripts(yaml, false, catalog)
		var he *httpError
		switch {
		case want == 0 && err != nil:
			t.Errorf("%q: %v", yaml, err)
		case want != 0 && (!errors.As(err, &he) || he.status != want):
			t.Errorf("%q: %v, want %d", yaml, err, want)
		}
	}
}

// A script of the catalog runs from the working directory of its run, by
// its interpreter.
func TestRunCatalogScript(t *testing.T) {
	var l lines
	a := runnerAPI(t)
	code, err := a.runFormScript(context.Background(), formScriptRun{
		Name: "hello", Runtime: "sh", Content: []byte("echo \"hello $1 from $(basename $0)\"\nexit 4\n"),
		Args: []string{"world"}, Timeout: 10 * time.Second,
	}, l.add)
	if err != nil || code != 4 {
		t.Fatalf("code %d, err %v", code, err)
	}
	if strings.Join(l.out, "") != "hello world from hello\n" {
		t.Errorf("stdout %q", l.out)
	}
}

// A script waits for a runner: none taking it, the output fails; the
// server never runs it.
func TestRunFormScriptNoRunner(t *testing.T) {
	for k, v := range map[string]string{"server.forms.runner_pickup_timeout": "300ms"} {
		old := viper.Get(k)
		viper.Set(k, v)
		t.Cleanup(func() { viper.Set(k, old) })
	}
	mr := miniredis.RunT(t)
	a := &Api{Redis: redis.NewClient(&redis.Options{Addr: mr.Addr()})}
	_, err := a.runFormScript(context.Background(), formScriptRun{Name: "x", Runtime: "sh", Content: []byte("true"), Timeout: time.Second}, func(string, int) {})
	if !errors.Is(err, formrunner.ErrNoRunner) {
		t.Errorf("err %v", err)
	}
	// a runtime is known until a runner tells the ones it has
	check := a.formScriptRuntimeCheck(context.Background())
	if err := check("python3"); err != nil {
		t.Errorf("python3 with no runner alive: %v", err)
	}
	if err := check("perl"); err == nil {
		t.Errorf("perl accepted")
	}
	mr.Set("oc3:form_scripts:runner:r1", `{"id":"r1","runtimes":["binary","sh"],"slots":1}`)
	check = a.formScriptRuntimeCheck(context.Background())
	if err := check("python3"); err == nil || !strings.Contains(err.Error(), "form runners") {
		t.Errorf("python3 the runners have not: %v", err)
	}
	if err := check("sh"); err != nil {
		t.Errorf("sh: %v", err)
	}
}

func TestFormScriptManifestGrants(t *testing.T) {
	check := (&Api{}).formScriptRuntimeCheck(context.Background())
	for _, c := range []struct {
		m  formScriptManifest
		ok bool
	}{
		{formScriptManifest{Runtime: "sh", Hosts: []string{"api.example.com", "*.example.org:8443"}}, true},
		{formScriptManifest{Runtime: "sh", Hosts: []string{"a b"}}, false},
		{formScriptManifest{Runtime: "sh", Networks: []string{"10.0.0.0/8"}}, true},
		{formScriptManifest{Runtime: "sh", Networks: []string{"ten"}}, false},
		{formScriptManifest{Runtime: "sh", Connectors: []string{"itsm"}}, true},
		{formScriptManifest{Runtime: "sh", Connectors: []string{"a/b"}}, false},
	} {
		if err := c.m.check(check); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.m, err)
		}
	}
	for raw, want := range map[string]string{
		"https://itsm.example.com/api": "itsm.example.com:443",
		"http://10.1.2.3:8080/x":       "10.1.2.3:8080",
		"http://h":                     "h:80",
		"":                             "",
	} {
		h, ok := urlHost(raw)
		if (want == "") == ok || (ok && h.String() != want) {
			t.Errorf("%q: %v %v", raw, h, ok)
		}
	}
}

// A run of a submission is stopped by the cancel of its submission.
func TestCancelFormScripts(t *testing.T) {
	a := runnerAPI(t)
	done := make(chan error, 1)
	go func() {
		_, err := a.runFormScript(context.Background(), formScriptRun{
			Name: "slow", Runtime: "sh", Content: []byte("sleep 30\n"), Timeout: time.Minute, ResultsID: 77,
		}, func(string, int) {})
		done <- err
	}()
	time.Sleep(300 * time.Millisecond)
	if n, err := a.cancelFormScripts(context.Background(), 77); err != nil || n != 1 {
		t.Fatalf("cancelled %d %v", n, err)
	}
	select {
	case err := <-done:
		if formScriptOutcome(-1, err) != "cancelled" {
			t.Errorf("err %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("not cancelled")
	}
	if n, _ := a.cancelFormScripts(context.Background(), 77); n != 0 {
		t.Errorf("%d runs left", n)
	}
}
