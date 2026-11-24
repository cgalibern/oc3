package compobj

import (
	"testing"
)

func TestForms(t *testing.T) {
	e := &Engine{Host: NewMockHost(), Classes: Builtin}
	info := func(c string) *Info {
		i, err := e.Info(c)
		if err != nil {
			t.Fatal(err)
		}
		return i
	}

	forms := Forms(info("sysctl"))
	if len(forms) != 1 || forms[0].Name != "sysctl" || forms[0].Type != FormTypeObject {
		t.Fatalf("sysctl forms %+v", forms)
	}
	def := forms[0].Definition
	out := def["Outputs"].([]any)[0].(map[string]any)
	if out["Dest"] != "compliance variable" || out["Class"] != "sysctl" || out["Format"] != "dict" {
		t.Errorf("sysctl output %v", out)
	}
	in := def["Inputs"].([]any)[0].(map[string]any)
	if in["Id"] != "key" || in["Mandatory"] != "Yes" || in["DisplayModeLabel"] != "key" || in["Type"] != "string" {
		t.Errorf("sysctl first input %v", in)
	}
	for _, v := range def["Inputs"].([]any) {
		in := v.(map[string]any)
		if in["Id"] == "op" {
			if c := in["Candidates"].([]any); len(c) != 3 {
				t.Errorf("sysctl op candidates %v", c)
			}
		}
	}

	out = Forms(info("user"))[0].Definition["Outputs"].([]any)[0].(map[string]any)
	if out["Format"] != "dict of dict" || out["Key"] != "user" || out["EmbedKey"] != "No" {
		t.Errorf("user output %v", out)
	}

	forms = Forms(info("keyval_with_fpath"))
	if len(forms) != 2 || forms[1].Name != "keyval_with_fpath.keys" || forms[1].Type != FormTypeEmbedded {
		t.Fatalf("keyval forms %+v", forms)
	}
	var keys map[string]any
	for _, v := range forms[0].Definition["Inputs"].([]any) {
		if in := v.(map[string]any); in["Id"] == "keys" {
			keys = in
		}
	}
	if keys["Type"] != "form" || keys["Form"] != "keyval_with_fpath.keys" {
		t.Errorf("keyval keys input %v", keys)
	}
	sub := forms[1].Definition
	if o := sub["Outputs"].([]any)[0].(map[string]any); o["Format"] != "list of dict" || o["Dest"] != nil {
		t.Errorf("keyval embedded output %v", o)
	}
	if len(sub["Inputs"].([]any)) != 3 {
		t.Errorf("keyval embedded inputs %v", sub["Inputs"])
	}

	// every builtin class gets its form
	names, _ := e.List()
	for _, n := range names {
		if len(Forms(info(n))) == 0 {
			t.Errorf("%s has no form", n)
		}
	}
	if pascal("strict_candidates") != "StrictCandidates" || pascal("display_mode_trim") != "DisplayModeTrim" {
		t.Error("pascal")
	}
}
