package serverhandlers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"testing"
	"time"

	"github.com/spf13/viper"
)

// TestPowerActionTimeout checks the time an agent is given to take a reboot
// or a shutdown: the one requested, else the setting, else 2m; a duration
// from 10s to 24h.
func TestPowerActionTimeout(t *testing.T) {
	defer viper.Set(powerActionTimeoutKey, nil)
	for _, c := range []struct {
		setting, requested string
		want               time.Duration
		wantErr            bool
	}{
		{"", "", 2 * time.Minute, false},
		{"5m", "", 5 * time.Minute, false},
		{"5m", "90s", 90 * time.Second, false},
		{"", "10s", 10 * time.Second, false},
		{"", "24h", 24 * time.Hour, false},
		{"", "1500ms", time.Second, true},
		{"", "9s", 0, true},
		{"", "25h", 0, true},
		{"", "soon", 0, true},
		{"", "120", 0, true},
		{"1s", "", 0, true},
	} {
		viper.Set(powerActionTimeoutKey, c.setting)
		got, err := powerActionTimeout(c.requested)
		if (err != nil) != c.wantErr {
			t.Errorf("setting %q, requested %q: err %v, wantErr %v", c.setting, c.requested, err, c.wantErr)
		} else if err == nil && got != c.want {
			t.Errorf("setting %q, requested %q: got %s, want %s", c.setting, c.requested, got, c.want)
		}
	}
}

// TestActionEntryTimeoutRefused checks a timeout is refused for anything but
// the reboot or the shutdown of a node, before the action is looked at.
func TestActionEntryTimeoutRefused(t *testing.T) {
	a := &Api{}
	log := slog.New(slog.DiscardHandler)
	for _, e := range []actionEntry{
		{NodeID: "n1", Action: "freeze", Timeout: "1m"},
		{NodeID: "n1", SvcID: "s1", Action: "reboot", Timeout: "1m"},
		{SvcID: "s1", Action: "shutdown", Timeout: "1m"},
		{ClusterID: "c1", Action: "reboot", Timeout: "1m"},
	} {
		_, err := a.queueActionEntry(actionActor{}, log, context.Background(), e)
		var refusal *actionRefusal
		if !errors.As(err, &refusal) || refusal.status != http.StatusBadRequest {
			t.Errorf("%+v: got %v, want a 400 refusal", e, err)
		}
	}
}
