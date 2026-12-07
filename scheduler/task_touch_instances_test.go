package scheduler

import (
	"testing"
	"time"

	"github.com/spf13/viper"
)

// TestTouchInstancesMaxAge checks 0 and empty disable the task, a duration
// of a minute or more is taken, a shorter one or a word refused, by the
// parser ValidateMaxAges uses at startup.
func TestTouchInstancesMaxAge(t *testing.T) {
	const key = "scheduler.task.touch_instances.max_age"
	defer viper.Set(key, nil)
	cases := []struct {
		value   string
		want    time.Duration
		wantErr bool
	}{
		{"", 0, false},
		{"0", 0, false},
		{"5m", 5 * time.Minute, false},
		{"1h", time.Hour, false},
		{"30s", 0, true},
		{"often", 0, true},
	}
	for _, c := range cases {
		viper.Set(key, c.value)
		got, err := touchInstancesMaxAge()
		if (err != nil) != c.wantErr {
			t.Errorf("%q: err = %v, wantErr %v", c.value, err, c.wantErr)
			continue
		}
		if got != c.want {
			t.Errorf("%q: got %s, want %s", c.value, got, c.want)
		}
	}
	if maxAgeParsers[key] == nil {
		t.Errorf("ValidateMaxAges does not parse %s with touchInstancesMaxAge: 0 would be refused at startup", key)
	}
}
