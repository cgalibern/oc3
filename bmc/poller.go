package bmc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

type (
	// PollerConfig is the configuration of oc3-bmc as a poller of the
	// collector: the BMC to read, their credentials and the rules come from
	// the collector, which applies the inventories.
	PollerConfig struct {
		Collector   CollectorConfig `yaml:"collector"`
		Concurrency int             `yaml:"concurrency"`
		// Timeout of each request to a BMC.
		Timeout time.Duration `yaml:"timeout"`
		// Retries is the count of the tries again of a request to a BMC
		// failing for a passing reason (5xx, 429, connection reset),
		// DefaultRetries when not set.
		Retries *int `yaml:"retries"`
		// Discovery are the limits of the discoveries: the addresses probed
		// in parallel (16) and the timeout of each probe (3s).
		Discovery struct {
			Concurrency int           `yaml:"concurrency"`
			Timeout     time.Duration `yaml:"timeout"`
		} `yaml:"discovery"`
	}

	// Poller reads the BMC the collector assigns to it.
	Poller struct {
		cfg       *PollerConfig
		collector *CollectorClient
		version   string
	}

	// PollerTask is a BMC to read, as the collector gives it.
	PollerTask struct {
		EndpointID int    `json:"endpoint_id"`
		Address    string `json:"address"`
		Insecure   bool   `json:"insecure"`
		Username   string `json:"username"`
		Password   string `json:"password"`
		// Inventory and Health are what to read: the inventory, due at the
		// inventory interval, the health of the components, at the health
		// interval.
		Inventory bool `json:"inventory"`
		Health    bool `json:"health"`
		// Events asks the entries of the logs of events (IML, SEL) created
		// since EventsSince of their log, since EventsFrom for a log never
		// read.
		Events      bool                 `json:"events"`
		EventsSince map[string]time.Time `json:"events_since"`
		EventsFrom  time.Time            `json:"events_from"`
	}

	// PollResult is the outcome of the read of a BMC: Err the failure sent
	// to the collector, of the kind Kind; HealthErr the failure of the
	// health alone, the inventory sent.
	PollResult struct {
		Task      PollerTask
		Kind      string
		Err       error
		HealthErr error
		// EventsErr is the failure of the read of the events alone, sent to
		// the collector with the rest.
		EventsErr error
		// Discovery is the outcome of a discovery, the result of a
		// discovery task, Task being empty.
		Discovery string
	}
)

// LoadPollerConfig reads the configuration file of a poller.
func LoadPollerConfig(path string) (*PollerConfig, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cfg PollerConfig
	if err := yaml.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if cfg.Collector.URL == "" {
		return nil, fmt.Errorf("%s: collector.url is required", path)
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 4
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.Collector.Timeout <= 0 {
		cfg.Collector.Timeout = 30 * time.Second
	}
	return &cfg, nil
}

// NewPoller returns the poller of the configuration.
func NewPoller(cfg *PollerConfig, version string) (*Poller, error) {
	password, err := secret(cfg.Collector.PasswordFile)
	if err != nil {
		return nil, fmt.Errorf("collector password: %w", err)
	}
	token, err := secret(cfg.Collector.TokenFile)
	if err != nil {
		return nil, fmt.Errorf("collector token: %w", err)
	}
	collector, err := NewCollectorClient(cfg.Collector.URL, cfg.Collector.User, password, token,
		TLSOptions{Insecure: cfg.Collector.Insecure, CAFile: cfg.Collector.CAFile}, cfg.Collector.Timeout)
	if err != nil {
		return nil, err
	}
	return &Poller{cfg: cfg, collector: collector, version: version}, nil
}

// connect returns a client of the BMC of a task, in a session the caller
// closes with Logout.
func (p *Poller) connect(ctx context.Context, t PollerTask) (*RedfishClient, error) {
	c, err := NewRedfishClient(t.Address, t.Username, t.Password, TLSOptions{Insecure: t.Insecure}, p.cfg.Timeout)
	if err != nil {
		return nil, err
	}
	if p.cfg.Retries != nil {
		c.Retries = max(*p.cfg.Retries, 0)
	}
	if err := c.Login(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

// errorKind classifies the failure of a read: the credentials refused, the
// BMC not answering, anything else.
func errorKind(err error) string {
	var netErr net.Error
	var opErr *net.OpError
	switch {
	case errors.Is(err, ErrUnauthorized):
		return "auth_failed"
	case errors.As(err, &opErr), errors.As(err, &netErr), errors.Is(err, context.DeadlineExceeded):
		return "unreachable"
	default:
		return "error"
	}
}

// Poll tells the collector the poller runs, reads the BMC it has to read now,
// at most Concurrency at a time, and sends their inventories.
func (p *Poller) Poll(ctx context.Context) ([]PollResult, error) {
	if err := p.collector.do(ctx, http.MethodPost, "/bmc/poller/heartbeat", map[string]string{"version": p.version}, nil); err != nil {
		return nil, err
	}
	var tasks struct {
		Data        []PollerTask    `json:"data"`
		Discoveries []DiscoveryTask `json:"discoveries"`
		// DiscoveryMax is the count of addresses a discovery probes at most.
		DiscoveryMax int `json:"discovery_max"`
	}
	if err := p.collector.do(ctx, http.MethodGet, "/bmc/poller/tasks", nil, &tasks); err != nil {
		return nil, err
	}
	results := make([]PollResult, len(tasks.Data))
	sem := make(chan struct{}, p.cfg.Concurrency)
	var wg sync.WaitGroup
	for i, t := range tasks.Data {
		wg.Add(1)
		go func(i int, t PollerTask) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = p.pollOne(ctx, t)
		}(i, t)
	}
	wg.Wait()
	for _, d := range tasks.Discoveries {
		results = append(results, p.discover(ctx, d, tasks.DiscoveryMax))
	}
	return results, nil
}

// discover probes the range of a discovery task and sends the BMC found, or
// why it failed.
func (p *Poller) discover(ctx context.Context, d DiscoveryTask, maxAddrs int) PollResult {
	if maxAddrs <= 0 {
		maxAddrs = DefaultDiscoveryMax
	}
	concurrency, timeout := p.cfg.Discovery.Concurrency, p.cfg.Discovery.Timeout
	if concurrency <= 0 {
		concurrency = 16
	}
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	r := PollResult{Task: PollerTask{Address: "discovery " + d.Addresses}}
	found, probed, err := Discover(ctx, d, maxAddrs, concurrency, timeout)
	body := map[string]any{"probed": probed, "found": found}
	if found == nil {
		body["found"] = []Found{}
	}
	if err != nil {
		r.Kind, r.Err = "error", err
		body["error"] = err.Error()
	} else {
		r.Discovery = fmt.Sprintf("%d addresses probed, %d BMC found", probed, len(found))
	}
	path := "/bmc/poller/discoveries/" + strconv.Itoa(d.ID) + "/result"
	if err := p.collector.do(ctx, http.MethodPost, path, body, nil); err != nil {
		r.Kind, r.Err = "error", fmt.Errorf("send the result: %w", err)
	}
	return r
}

// pollOne reads what the task asks of a BMC, its inventory, the health of
// its components, the entries of its logs of events, in one session, and sends them, or why it failed.
// A failure of one does not lose the other: the inventory read is sent when
// the health fails (HealthErr), and the health is read and sent with the
// failure of the inventory, unless the BMC is unreachable or refuses the
// credentials.
func (p *Poller) pollOne(ctx context.Context, t PollerTask) PollResult {
	r := PollResult{Task: t}
	body := map[string]any{}
	var failed error
	if c, err := p.connect(ctx, t); err != nil {
		failed = err
	} else {
		defer c.Logout(ctx)
		if t.Inventory || (!t.Health && !t.Events) {
			if inv, err := Collect(ctx, c); err != nil {
				failed = err
			} else {
				serials := inv.Serials
				if serials == nil {
					serials = []string{}
				}
				body["inventory"] = map[string]any{"serials": serials, "host_name": inv.HostName, "fields": inv.Fields}
			}
		}
		if t.Health && (failed == nil || errorKind(failed) == "error") {
			h, err := CollectHealth(ctx, c)
			switch {
			case err == nil:
				body["health"] = h
			case body["inventory"] != nil:
				r.HealthErr = err
			case failed == nil:
				failed = err
			}
		}
		if t.Events && (failed == nil || errorKind(failed) == "error") {
			if events, err := CollectEvents(ctx, c, t.EventsSince, t.EventsFrom); err != nil {
				r.EventsErr = err
				body["events_error"] = err.Error()
			} else {
				body["events"] = events
			}
		}
	}
	if failed != nil {
		r.Kind, r.Err = errorKind(failed), failed
		body["error"] = map[string]string{"kind": r.Kind, "message": failed.Error()}
	}
	path := "/bmc/poller/tasks/" + strconv.Itoa(t.EndpointID) + "/result"
	if err := p.collector.do(ctx, http.MethodPost, path, body, nil); err != nil {
		r.Kind, r.Err = "error", fmt.Errorf("send the result: %w", err)
	}
	return r
}
