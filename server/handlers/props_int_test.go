package serverhandlers

import (
	"testing"

	"github.com/opensvc/oc3/schema"
)

// A nullable integer column, a datum a node may never have reported, is selected
// bare, so that its NULL reaches the client as null; a NOT NULL one keeps the
// COALESCE, its value unchanged.
func TestColIntNullable(t *testing.T) {
	node := propsMapping["node"].Props
	for _, prop := range []string{"cpu_cores", "cpu_dies", "cpu_threads", "mem_banks", "mem_slots", "mem_bytes", "power_supply_nb"} {
		def := node[prop]
		if got, want := def.selectExpr(), def.Col.Qualified(); got != want {
			t.Errorf("node %s: select %q, want %q", prop, got, want)
		}
		if def.Kind != "int64" {
			t.Errorf("node %s: kind %q, want int64", prop, def.Kind)
		}
	}
	if schema.DiskinfoDiskLevel.Nullable {
		t.Fatal("diskinfo.disk_level is expected NOT NULL")
	}
	def := propsMapping["disk"].Props["disk_level"]
	if got, want := def.selectExpr(), "COALESCE("+schema.DiskinfoDiskLevel.Qualified()+", 0)"; got != want {
		t.Errorf("disk disk_level: select %q, want %q", got, want)
	}
}

// Counts and flags read as numbers even over a nullable derived column.
func TestColCountAndFlagKeepZero(t *testing.T) {
	cases := map[string][]string{
		"clusterList":          {"node_count", "svc_count"},
		"orchestrationList":    {"step_count", "run_count"},
		"orchestrationRunList": {"step_count", "steps_done"},
		"service_action":       {"cron", "alert", "ack"},
	}
	for resource, props := range cases {
		mapping, ok := propsMapping[resource]
		if !ok {
			t.Fatalf("no %s mapping", resource)
		}
		for _, prop := range props {
			def, ok := mapping.Props[prop]
			if !ok || def.Col == nil {
				t.Fatalf("%s: no prop %s", resource, prop)
			}
			if want := "COALESCE(" + def.Col.Qualified() + ", 0)"; def.selectExpr() != want {
				t.Errorf("%s %s: select %q, want %q", resource, prop, def.selectExpr(), want)
			}
		}
	}
}
