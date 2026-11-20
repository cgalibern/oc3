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
	}

	// Poller reads the BMC the collector assigns to it.
	Poller struct {
		cfg       *PollerConfig
		collector *CollectorClient
		version   string
		// collect reads a BMC: Collect over Redfish, replaced in the tests.
		collect func(ctx context.Context, t PollerTask) (*Inventory, error)
		// collectHealth reads the health of the components of a BMC:
		// CollectHealth over Redfish.
		collectHealth func(ctx context.Context, t PollerTask) (*Health, error)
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
	}

	// PollResult is the outcome of the read of a BMC.
	PollResult struct {
		Task PollerTask
		Kind string
		Err  error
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
	p := &Poller{cfg: cfg, collector: collector, version: version}
	client := func(t PollerTask) (*RedfishClient, error) {
		return NewRedfishClient(t.Address, t.Username, t.Password, TLSOptions{Insecure: t.Insecure}, cfg.Timeout)
	}
	p.collect = func(ctx context.Context, t PollerTask) (*Inventory, error) {
		c, err := client(t)
		if err != nil {
			return nil, err
		}
		return Collect(ctx, c)
	}
	p.collectHealth = func(ctx context.Context, t PollerTask) (*Health, error) {
		c, err := client(t)
		if err != nil {
			return nil, err
		}
		return CollectHealth(ctx, c)
	}
	return p, nil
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
		Data []PollerTask `json:"data"`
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
	return results, nil
}

// pollOne reads what the task asks of a BMC, its inventory, the health of
// its components, or both, and sends them, or why it failed.
func (p *Poller) pollOne(ctx context.Context, t PollerTask) PollResult {
	r := PollResult{Task: t}
	body := map[string]any{}
	err := func() error {
		if t.Inventory || !t.Health {
			inv, err := p.collect(ctx, t)
			if err != nil {
				return err
			}
			serials := inv.Serials
			if serials == nil {
				serials = []string{}
			}
			body["inventory"] = map[string]any{"serials": serials, "host_name": inv.HostName, "fields": inv.Fields}
		}
		if t.Health {
			h, err := p.collectHealth(ctx, t)
			if err != nil {
				return err
			}
			body["health"] = h
		}
		return nil
	}()
	if err != nil {
		r.Kind, r.Err = errorKind(err), err
		body = map[string]any{"error": map[string]string{"kind": r.Kind, "message": err.Error()}}
	}
	path := "/bmc/poller/tasks/" + strconv.Itoa(t.EndpointID) + "/result"
	if err := p.collector.do(ctx, http.MethodPost, path, body, nil); err != nil {
		r.Kind, r.Err = "error", fmt.Errorf("send the result: %w", err)
	}
	return r
}
