package formrunner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/go-redis/redis/v8"
)

// Daemon is a runner: Slots scripts at most run together, the one of slot i
// as the uid UIDBase+i (and the gid as much), in its sandbox.
type Daemon struct {
	Redis    *redis.Client
	ID       string
	Version  string
	Slots    int
	UIDBase  int
	WorkRoot string
	Limits   map[string]uint64
	Helper   []string
	// MaxTimeout bounds the timeout of a job.
	MaxTimeout time.Duration
	// Egress, when set, is the egress proxy the scripts reach the hosts of
	// their manifest through; none reach the network otherwise.
	Egress *Egress
	Log    *slog.Logger

	// unsandboxed runs the scripts in the process of the runner, as
	// TestRunner does.
	unsandboxed bool
}

// TestRunner serves the jobs of the queue until ctx ends, for the tests of a
// server: one slot, no sandbox, the scripts running as the caller, with its
// files. Never a runner of a collector.
func TestRunner(ctx context.Context, r *redis.Client, log *slog.Logger) error {
	d := &Daemon{Redis: r, ID: "test", Slots: 1, MaxTimeout: time.Minute, Log: log, unsandboxed: true}
	return d.Run(ctx)
}

func (d *Daemon) sandbox(slot int) *Sandbox {
	if d.unsandboxed {
		return nil
	}
	return &Sandbox{
		UID:      d.UIDBase + slot,
		GID:      d.UIDBase + slot,
		WorkRoot: d.WorkRoot,
		Limits:   d.Limits,
		Helper:   d.Helper,
	}
}

// Run runs the jobs of the queue until ctx ends.
func (d *Daemon) Run(ctx context.Context) error {
	if d.Slots <= 0 {
		return errors.New("no slot")
	}
	if d.UIDBase <= 0 && !d.unsandboxed {
		return errors.New("the scripts may not run as root: uid_base is a uid of its own")
	}
	// what a runner stopped left running
	for slot := 0; slot < d.Slots && !d.unsandboxed; slot++ {
		Reap(d.UIDBase + slot)
	}
	runtimes := Installed()
	if d.Egress != nil {
		go func() {
			if err := d.Egress.Serve(ctx); err != nil {
				d.Log.Error("form egress proxy stopped", "error", err)
			}
		}()
	}
	d.Log.Info(fmt.Sprintf("form runner %s: %d slots, uids %d-%d, runtimes %s",
		d.ID, d.Slots, d.UIDBase, d.UIDBase+d.Slots-1, strings.Join(runtimes, " ")))

	// the runner says it is alive until its slots reported the end of their
	// scripts, killed as it stops
	hbCtx, hbStop := context.WithCancel(context.WithoutCancel(ctx))
	hbDone := make(chan struct{})
	go func() {
		defer close(hbDone)
		d.heartbeat(hbCtx, runtimes)
	}()
	var wg sync.WaitGroup
	for slot := 0; slot < d.Slots; slot++ {
		wg.Add(1)
		go func(slot int) {
			defer wg.Done()
			d.serve(ctx, slot)
		}(slot)
	}
	wg.Wait()
	hbStop()
	<-hbDone
	return ctx.Err()
}

func (d *Daemon) heartbeat(ctx context.Context, runtimes []string) {
	key := runnerKeyPrefix + d.ID
	defer d.Redis.Del(context.WithoutCancel(ctx), key)
	t := time.NewTicker(heartbeatTTL / 3)
	defer t.Stop()
	for {
		b, _ := json.Marshal(RunnerInfo{ID: d.ID, Version: d.Version, Runtimes: runtimes, Slots: d.Slots, At: time.Now()})
		if err := d.Redis.Set(ctx, key, b, heartbeatTTL).Err(); err != nil && ctx.Err() == nil {
			d.Log.Warn("form runner heartbeat", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// serve runs the jobs of a slot, one after the other.
func (d *Daemon) serve(ctx context.Context, slot int) {
	for ctx.Err() == nil {
		res, err := d.Redis.BRPop(ctx, 5*time.Second, QueueKey).Result()
		switch {
		case errors.Is(err, redis.Nil):
			continue
		case err != nil:
			if ctx.Err() == nil {
				d.Log.Warn("form runner queue", "error", err)
				time.Sleep(time.Second)
			}
			continue
		}
		var job Job
		if err := json.Unmarshal([]byte(res[1]), &job); err != nil || job.ID == "" {
			d.Log.Warn("form runner: invalid job dropped", "error", err)
			continue
		}
		if !job.Expires.IsZero() && time.Now().After(job.Expires) {
			// its server gave up on it, or stopped
			d.Log.Warn("form runner: expired job dropped", "job", job.ID, "script", job.Name)
			continue
		}
		d.run(ctx, slot, job)
	}
}

// run runs a job in the sandbox of the slot, reporting its start, its
// lines and its end.
func (d *Daemon) run(ctx context.Context, slot int, job Job) {
	key := eventsKey(job.ID)
	bg := context.WithoutCancel(ctx)
	push := func(ev Event) {
		b, _ := json.Marshal(ev)
		pipe := d.Redis.Pipeline()
		pipe.RPush(bg, key, b)
		pipe.Expire(bg, key, eventsTTL)
		if _, err := pipe.Exec(bg); err != nil {
			d.Log.Warn("form runner report", "job", job.ID, "error", err)
		}
	}
	push(Event{Type: EventStart, Runner: d.ID})
	log := d.Log.With("job", job.ID, "script", job.Name, "slot", slot)
	begin := time.Now()

	timeout := job.Timeout
	if timeout <= 0 || (d.MaxTimeout > 0 && timeout > d.MaxTimeout) {
		timeout = d.MaxTimeout
	}
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	// the server cancels a job by a key of its own
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-t.C:
				if d.Redis.Exists(bg, cancelKey(job.ID)).Val() == 1 {
					log.Info("form script cancelled")
					cancel()
					return
				}
			}
		}
	}()
	env := job.Env
	if len(job.Hosts) > 0 && d.Egress != nil {
		if err := d.Egress.Set(slot, Grant{Job: job.ID, Script: job.Name, Hosts: job.Hosts, Networks: job.Networks}); err != nil {
			push(Event{Type: EventEnd, Code: -1, Error: err.Error()})
			return
		}
		defer d.Egress.Clear(slot)
		env = map[string]string{}
		for k, v := range job.Env {
			env[k] = v
		}
		for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"} {
			env[k] = d.Egress.URL()
		}
	}
	var result []byte
	spec := Spec{
		Command: ContentCommand(job.Name, job.Runtime, job.Content),
		Args:    job.Args,
		Env:     env,
		Stdin:   job.Stdin,
		Files:   job.Files,
		Timeout: timeout,
		Sandbox: d.sandbox(slot),
	}
	if job.Result {
		spec.Result = &result
	}
	code, err := Run(runCtx, spec, func(line string, stream int) {
		push(Event{Type: EventLine, Line: line, Stream: stream})
	})
	end := Event{Type: EventEnd, Code: code, Result: result}
	if err != nil {
		end.Error = err.Error()
		end.Timeout = errors.Is(err, ErrTimeout)
	}
	push(end)
	log.Info("form script ran", "code", code, "error", end.Error, "duration", time.Since(begin).String(), "queued", begin.Sub(job.Queued).String())
}
