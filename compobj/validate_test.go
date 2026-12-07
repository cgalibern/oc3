package compobj

import (
	"errors"
	"strings"
	"testing"
)

// A rule tried from the designer is validated by its class first, as a node
// reads it: a json dict, a list of them, or a string.
func TestValidateRule(t *testing.T) {
	custom := map[string][]byte{
		"mycheck": []byte(`return {
  class = "mycheck",
  prefix = "OSVC_COMP_MYCHECK_",
  check = function(rule) return OK end,
  validate = function(rule) if rule.name == nil then return "name is mandatory" end end,
}`),
		"broken": []byte(`return {`),
	}
	classes := ClassesFS(custom)
	for _, c := range []struct {
		class, value, want string
	}{
		{"sysctl", `{"key": "vm.swappiness", "value": 10}`, ""},
		{"sysctl", `[{"key": "vm.swappiness", "value": 10}, {"key": "kernel.x"}]`, "value is mandatory"},
		{"sysctl", `{"value": 10}`, "key is mandatory"},
		{"sysctl", `not json`, "a rule is a dict"},
		{"authkey_list", `{}`, "action should be equal to add or del"},
		{"mycheck", `{"name": "x"}`, ""},
		{"mycheck", `{}`, "name is mandatory"},
		{"broken", `{}`, "not found"},
		{"nosuchclass", `{}`, "not found"},
		{"Bad-Name", `{}`, "invalid class name"},
	} {
		err := ValidateRule(classes, c.class, c.value)
		switch {
		case c.want == "" && err != nil:
			t.Errorf("%s %s: %v", c.class, c.value, err)
		case c.want != "" && (err == nil || !errors.Is(err, ErrInvalidRule) || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s %s: got %v, want an invalid rule error with %q", c.class, c.value, err, c.want)
		}
	}
}
