package scheduler

import (
	"slices"
	"testing"
	"time"

	"github.com/spf13/viper"

	"github.com/opensvc/oc3/cdb"
)

// TestDeletedInstancesMaxAge checks 0 and empty disable the trash, a duration
// of a minute or more is taken, a shorter one or a word refused, the setting
// validated at startup and the task registered.
func TestDeletedInstancesMaxAge(t *testing.T) {
	const key = cdb.DeletedInstancesMaxAgeKey
	defer viper.Set(key, nil)
	cases := []struct {
		value   string
		want    time.Duration
		wantErr bool
	}{
		{"", 0, false},
		{"0", 0, false},
		{"1m", time.Minute, false},
		{"24h", 24 * time.Hour, false},
		{"2d", 48 * time.Hour, false},
		{"30s", 0, true},
		{"often", 0, true},
	}
	for _, c := range cases {
		viper.Set(key, c.value)
		got, err := deletedInstancesMaxAge()
		if (err != nil) != c.wantErr {
			t.Errorf("%q: err = %v, wantErr %v", c.value, err, c.wantErr)
			continue
		}
		if got != c.want {
			t.Errorf("%q: got %s, want %s", c.value, got, c.want)
		}
	}
	if maxAgeParsers[key] == nil {
		t.Errorf("ValidateMaxAges does not parse %s", key)
	}
	if !slices.ContainsFunc([]Task(Tasks), func(task Task) bool { return task.name == TaskPurgeDeletedInstances.name }) {
		t.Errorf("task %s not registered", TaskPurgeDeletedInstances.name)
	}
}
