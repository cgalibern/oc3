package formrunner

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
)

func testRedis(t *testing.T) *redis.Client {
	t.Helper()
	mr := miniredis.RunT(t)
	r := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = r.Close() })
	return r
}

// startDaemon runs a runner of a slot on r until the test ends.
func startDaemon(t *testing.T, r *redis.Client) {
	t.Helper()
	sb := testSandbox(t, 2)
	d := &Daemon{
		Redis:      r,
		ID:         "test",
		Slots:      1,
		UIDBase:    sb.UID,
		Limits:     sb.Limits,
		Helper:     sb.Helper,
		MaxTimeout: time.Minute,
		Log:        slog.Default(),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = d.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

func TestClientRunsByTheRunner(t *testing.T) {
	r := testRedis(t)
	startDaemon(t, r)
	var l lines
	c := Client{Redis: r, Pickup: 5 * time.Second}
	code, err := c.Run(context.Background(), Job{
		Name:    "hello",
		Runtime: "sh",
		Content: []byte("echo \"hello $1 $OC3_FORM_ID $(id -u)\"\necho err >&2\nexit 5\n"),
		Args:    []string{"world"},
		Env:     map[string]string{"OC3_FORM_ID": "7"},
		Timeout: 10 * time.Second,
	}, nil, l.add)
	if err != nil || code != 5 {
		t.Fatalf("code %d, err %v", code, err)
	}
	if strings.Join(l.out, "") != "hello world 7 31002\n" || strings.Join(l.err, "") != "err\n" {
		t.Errorf("out %q err %q", l.out, l.err)
	}
	runners, err := Runners(context.Background(), r)
	if err != nil || len(runners) != 1 || runners[0].ID != "test" || len(runners[0].Runtimes) == 0 {
		t.Errorf("runners %+v %v", runners, err)
	}
	// nothing left of the job
	if keys := r.Keys(context.Background(), "oc3:form_scripts:job:*").Val(); len(keys) != 0 {
		t.Errorf("keys left %v", keys)
	}
}

func TestClientTimeout(t *testing.T) {
	requireSignals(t)
	r := testRedis(t)
	startDaemon(t, r)
	c := Client{Redis: r, Pickup: 5 * time.Second}
	begin := time.Now()
	_, err := c.Run(context.Background(), Job{Name: "slow", Runtime: "sh", Content: []byte("echo start\nsleep 30\n"), Timeout: 500 * time.Millisecond}, nil, func(string, int) {})
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("err %v", err)
	}
	if d := time.Since(begin); d > 5*time.Second {
		t.Errorf("returned after %s", d)
	}
}

func TestClientCancel(t *testing.T) {
	requireSignals(t)
	r := testRedis(t)
	startDaemon(t, r)
	c := Client{Redis: r, Pickup: 5 * time.Second}
	ctx, cancel := context.WithCancel(context.Background())
	started := make(chan struct{})
	go func() {
		<-started
		cancel()
	}()
	begin := time.Now()
	_, err := c.Run(ctx, Job{Name: "slow", Runtime: "sh", Content: []byte("echo start\nsleep 30\n"), Timeout: time.Minute}, nil, func(line string, _ int) {
		if line == "start\n" {
			close(started)
		}
	})
	if err == nil || !strings.Contains(err.Error(), "canceled") {
		t.Fatalf("err %v", err)
	}
	if d := time.Since(begin); d > 8*time.Second {
		t.Errorf("returned after %s", d)
	}
}

func TestClientNoRunner(t *testing.T) {
	r := testRedis(t)
	c := Client{Redis: r, Pickup: 300 * time.Millisecond}
	_, err := c.Run(context.Background(), Job{Name: "x", Runtime: "sh", Content: []byte("true"), Timeout: time.Second}, nil, func(string, int) {})
	if !errors.Is(err, ErrNoRunner) {
		t.Fatalf("err %v", err)
	}
	// the job is not left for a runner coming later
	if n := r.LLen(context.Background(), QueueKey).Val(); n != 0 {
		t.Errorf("%d jobs left", n)
	}
}

// A job its server gave up on is dropped by the runner.
func TestDaemonDropsExpired(t *testing.T) {
	r := testRedis(t)
	startDaemon(t, r)
	c := Client{Redis: r, Pickup: 5 * time.Second}
	// queued long ago
	job := Job{ID: "old", Name: "x", Runtime: "sh", Content: []byte("echo ran"), Timeout: time.Second, Expires: time.Now().Add(-time.Second)}
	b := mustJSON(t, job)
	r.LPush(context.Background(), QueueKey, b)
	// a job after it runs
	if code, err := c.Run(context.Background(), Job{Name: "y", Runtime: "sh", Content: []byte("true"), Timeout: time.Second}, nil, func(string, int) {}); err != nil || code != 0 {
		t.Fatalf("code %d err %v", code, err)
	}
	if n := r.LLen(context.Background(), eventsKey("old")).Val(); n != 0 {
		t.Errorf("the expired job ran: %d events", n)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A runner gone while it runs a script, killed, its server stops waiting for
// it once its heartbeat expires.
func TestClientRunnerLost(t *testing.T) {
	mr := miniredis.RunT(t)
	r := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	t.Cleanup(func() { _ = r.Close() })
	old := aliveCheck
	aliveCheck = 200 * time.Millisecond
	t.Cleanup(func() { aliveCheck = old })
	// a fake runner: takes the job, says it started, then dies
	go func() {
		res, err := r.BRPop(context.Background(), 5*time.Second, QueueKey).Result()
		if err != nil {
			return
		}
		var job Job
		_ = json.Unmarshal([]byte(res[1]), &job)
		r.Set(context.Background(), runnerKeyPrefix+"ghost", "{}", time.Second)
		r.RPush(context.Background(), eventsKey(job.ID), mustJSON(t, Event{Type: EventStart, Runner: "ghost"}))
		mr.FastForward(2 * time.Second)
	}()
	c := Client{Redis: r, Pickup: 5 * time.Second}
	begin := time.Now()
	_, err := c.Run(context.Background(), Job{Name: "x", Runtime: "sh", Content: []byte("sleep 60"), Timeout: time.Hour}, nil, func(string, int) {})
	if !errors.Is(err, ErrRunnerLost) {
		t.Fatalf("err %v", err)
	}
	if d := time.Since(begin); d > 5*time.Second {
		t.Errorf("returned after %s", d)
	}
}
