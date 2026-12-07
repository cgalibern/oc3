package formrunner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/go-redis/redis/v8"
	"github.com/google/uuid"
)

// The server hands a script to the runners by Redis: it pushes the job on
// the queue, a runner pops it and reports the run on a list of events of
// its own, the job's, which the server reads as they come. A runner tells it
// is alive, and the runtimes it has, by a key of its own renewed while it
// runs.

const (
	// QueueKey is the list of the jobs waiting for a runner.
	QueueKey = "oc3:form_scripts:queue"
	// runnerKeyPrefix prefixes the key of a runner alive.
	runnerKeyPrefix = "oc3:form_scripts:runner:"
	// eventsTTL is how long the events of a job are kept after the last.
	eventsTTL = 10 * time.Minute
	// heartbeatTTL is how long a runner is said alive after it last told so.
	heartbeatTTL = 30 * time.Second
)

// aliveCheck is how often the server checks the runner of a job is alive.
var aliveCheck = 10 * time.Second

func eventsKey(id string) string { return "oc3:form_scripts:job:" + id + ":events" }
func cancelKey(id string) string { return "oc3:form_scripts:job:" + id + ":cancel" }

// Job is a script to run.
type Job struct {
	ID string `json:"id"`
	// Name is the file name of the script in its working directory.
	Name    string            `json:"name"`
	Runtime string            `json:"runtime"`
	Content []byte            `json:"content"`
	Args    []string          `json:"args,omitempty"`
	Env     map[string]string `json:"env,omitempty"`
	Timeout time.Duration     `json:"timeout"`
	Queued  time.Time         `json:"queued"`
	// Expires is when the server gives up waiting for a runner to take the
	// job: a runner drops it past.
	Expires time.Time `json:"expires"`
	// Stdin is the standard input of the script.
	Stdin []byte `json:"stdin,omitempty"`
	// Files are written in its working directory (Spec).
	Files map[string][]byte `json:"files,omitempty"`
	// Hosts are those the script may connect to, through the egress proxy of
	// the runner, at the public addresses or in Networks.
	Hosts    []HostRule `json:"hosts,omitempty"`
	Networks []string   `json:"networks,omitempty"`
	// Result asks for the result of the script, on its file descriptor 3.
	Result bool `json:"result,omitempty"`
}

// Event types.
const (
	EventStart = "start"
	EventLine  = "line"
	EventEnd   = "end"
)

// Event is what a runner reports of a job.
type Event struct {
	Type   string `json:"type"`
	Runner string `json:"runner,omitempty"`
	// Line, of Stream 0 for stdout, 1 for stderr, for a line.
	Line   string `json:"line,omitempty"`
	Stream int    `json:"stream,omitempty"`
	// Code, Error, Timeout and Result, for the end.
	Code    int    `json:"code,omitempty"`
	Error   string `json:"error,omitempty"`
	Timeout bool   `json:"timeout,omitempty"`
	Result  []byte `json:"result,omitempty"`
}

// RunnerInfo is what a runner alive tells of itself.
type RunnerInfo struct {
	ID       string    `json:"id"`
	Version  string    `json:"version,omitempty"`
	Runtimes []string  `json:"runtimes"`
	Slots    int       `json:"slots"`
	At       time.Time `json:"at"`
}

// ErrNoRunner tells no runner took a job in time.
var ErrNoRunner = errors.New("no form runner took the script")

// ErrRunnerLost tells the runner of a job stopped reporting it.
var ErrRunnerLost = errors.New("the form runner stopped reporting the script")

// Client hands the scripts to the runners.
type Client struct {
	Redis *redis.Client
	// Pickup bounds the wait for a runner to take a job.
	Pickup time.Duration
}

// Run has the job run by a runner, each line of its output going to onLine,
// its result to result when the job asks for it, and returns as Run does:
// the exit code, or an error when the script could not run, ErrTimeout when
// it was killed past its timeout. The run is cancelled when ctx ends, or by
// Cancel.
func (c Client) Run(ctx context.Context, job Job, result *[]byte, onLine func(line string, stream int)) (int, error) {
	if job.ID == "" {
		job.ID = uuid.NewString()
	}
	pickup := c.Pickup
	if pickup <= 0 {
		pickup = 30 * time.Second
	}
	job.Queued = time.Now()
	job.Expires = job.Queued.Add(pickup)
	b, err := json.Marshal(job)
	if err != nil {
		return -1, err
	}
	if err := c.Redis.LPush(ctx, QueueKey, b).Err(); err != nil {
		return -1, fmt.Errorf("queue the script: %w", err)
	}
	key := eventsKey(job.ID)
	defer c.Redis.Del(context.WithoutCancel(ctx), key)

	started, cancelled, taken := false, false, false
	// the runner of the job, once started, checked alive every aliveCheck
	var runner string
	nextAliveCheck := time.Now().Add(aliveCheck)
	// past its timeout, the runner kills the script and reports its end: a
	// runner that does not within the grace is lost
	deadline := time.Now().Add(pickup)
	for {
		if ctx.Err() != nil && !cancelled {
			cancelled = true
			c.Redis.Set(context.WithoutCancel(ctx), cancelKey(job.ID), "1", job.Timeout+time.Minute)
			if !started && c.Redis.LRem(context.WithoutCancel(ctx), QueueKey, 1, b).Val() == 1 {
				return -1, ctx.Err()
			}
			// the runner sees the cancel and reports the end
			deadline = time.Now().Add(WaitDelay + 10*time.Second)
		}
		wait := time.Until(deadline)
		if wait <= 0 {
			if !started {
				if taken || c.Redis.LRem(context.WithoutCancel(ctx), QueueKey, 1, b).Val() == 1 {
					// not taken, or taken and dropped, too late
					return -1, fmt.Errorf("%w within %s", ErrNoRunner, pickup)
				}
				// taken meanwhile: its start is coming
				taken = true
				deadline = time.Now().Add(10 * time.Second)
				continue
			}
			return -1, ErrRunnerLost
		}
		if started && runner != "" && time.Now().After(nextAliveCheck) {
			nextAliveCheck = time.Now().Add(aliveCheck)
			if n, err := c.Redis.Exists(context.WithoutCancel(ctx), runnerKeyPrefix+runner).Result(); err == nil && n == 0 {
				return -1, fmt.Errorf("%w: %s is gone", ErrRunnerLost, runner)
			}
		}
		// wake up each second to see ctx end, the least a blocking pop waits
		wait = time.Second
		res, err := c.Redis.BLPop(context.WithoutCancel(ctx), wait, key).Result()
		if errors.Is(err, redis.Nil) {
			continue
		} else if err != nil {
			return -1, fmt.Errorf("read the run of the script: %w", err)
		}
		var ev Event
		if err := json.Unmarshal([]byte(res[1]), &ev); err != nil {
			continue
		}
		switch ev.Type {
		case EventStart:
			started, runner = true, ev.Runner
			if !cancelled {
				deadline = time.Now().Add(job.Timeout + WaitDelay + 15*time.Second)
			}
		case EventLine:
			onLine(ev.Line, ev.Stream)
		case EventEnd:
			switch {
			case ev.Timeout && ev.Error != "":
				return -1, fmt.Errorf("%w%s", ErrTimeout, strings.TrimPrefix(ev.Error, ErrTimeout.Error()))
			case ev.Timeout:
				return -1, ErrTimeout
			case ev.Error != "":
				return -1, errors.New(ev.Error)
			}
			if result != nil {
				*result = ev.Result
			}
			return ev.Code, nil
		}
	}
}

// Runners returns the runners alive, by id.
func Runners(ctx context.Context, r *redis.Client) ([]RunnerInfo, error) {
	var l []RunnerInfo
	iter := r.Scan(ctx, 0, runnerKeyPrefix+"*", 100).Iterator()
	for iter.Next(ctx) {
		b, err := r.Get(ctx, iter.Val()).Bytes()
		if err != nil {
			continue
		}
		var info RunnerInfo
		if json.Unmarshal(b, &info) == nil {
			l = append(l, info)
		}
	}
	if err := iter.Err(); err != nil {
		return nil, err
	}
	sort.Slice(l, func(i, j int) bool { return l[i].ID < l[j].ID })
	return l, nil
}

// Cancel has the runner of the job kill its script, as the server running
// it does when its request ends.
func Cancel(ctx context.Context, r *redis.Client, id string) error {
	return r.Set(ctx, cancelKey(id), "1", time.Hour).Err()
}
