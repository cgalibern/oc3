package worker

import (
	"encoding/json"
	"testing"
)

// TestAToInstanceResourceLog checks the status log of a resource, decoded
// from the json of a daemon status as the feed decodes it, is stored a line
// by entry: the "<level>: <message>" strings of a v2 agent as they are, the
// {"level", "message"} objects of a v3 agent so formatted.
func TestAToInstanceResourceLog(t *testing.T) {
	cases := []struct {
		name, json, want string
	}{
		{"v2", `{"status": "n/a", "log": ["info: not evaluated (instance not up)", "warn: check is not set"]}`,
			"info: not evaluated (instance not up)\nwarn: check is not set"},
		{"v3", `{"status": "warn", "log": [{"level": "warn", "message": "vg not found"}, {"level": "info", "message": "x"}]}`,
			"warn: vg not found\ninfo: x"},
		{"empty", `{"status": "up", "log": []}`, ""},
		{"none", `{"status": "up"}`, ""},
		{"null", `{"status": "up", "log": null}`, ""},
	}
	for _, c := range cases {
		var a map[string]any
		if err := json.Unmarshal([]byte(c.json), &a); err != nil {
			t.Fatalf("%s: %s", c.name, err)
		}
		res := aToInstanceResource(a, "svc", "node", "", "app#1", false)
		if res.Log != c.want {
			t.Errorf("%s: log %q, want %q", c.name, res.Log, c.want)
		}
	}
}
