package bmc

import (
	"context"
	"fmt"
	"sync"
)

type (
	// Result is what a sync did of a BMC.
	Result struct {
		Address  string
		Nodename string
		NodeID   string
		By       string
		Changes  []Change
		Applied  bool
		Err      error
	}

	// Syncer reads the BMCs of a configuration and completes their nodes.
	Syncer struct {
		cfg       *Config
		rules     map[string]Rule
		collector *CollectorClient
		// collect reads a BMC: Collect over Redfish, replaced in the tests.
		collect func(ctx context.Context, b BMCConfig) (*Inventory, error)
	}
)

// NewSyncer returns the syncer of the configuration.
func NewSyncer(cfg *Config) (*Syncer, error) {
	rules, err := Rules(cfg.Fields)
	if err != nil {
		return nil, err
	}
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
	s := &Syncer{cfg: cfg, rules: rules, collector: collector}
	s.collect = s.collectRedfish
	return s, nil
}

func (s *Syncer) collectRedfish(ctx context.Context, b BMCConfig) (*Inventory, error) {
	password, err := secret(b.PasswordFile)
	if err != nil {
		return nil, fmt.Errorf("password: %w", err)
	}
	insecure := b.Insecure != nil && *b.Insecure
	c, err := NewRedfishClient(b.Address, b.User, password, TLSOptions{Insecure: insecure, CAFile: b.CAFile}, b.Timeout)
	if err != nil {
		return nil, err
	}
	if err := c.Login(ctx); err != nil {
		return nil, err
	}
	defer c.Logout(ctx)
	return Collect(ctx, c)
}

// Sync reads every BMC, at most Concurrency at a time, and applies the changes
// to their nodes, unless dryRun. The results are in the order of the
// configuration.
func (s *Syncer) Sync(ctx context.Context, dryRun bool) []Result {
	results := make([]Result, len(s.cfg.BMCs))
	sem := make(chan struct{}, s.cfg.Concurrency)
	var wg sync.WaitGroup
	for i, b := range s.cfg.BMCs {
		wg.Add(1)
		go func(i int, b BMCConfig) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = s.syncOne(ctx, s.cfg.resolved(b), dryRun)
		}(i, b)
	}
	wg.Wait()
	return results
}

func (s *Syncer) syncOne(ctx context.Context, b BMCConfig, dryRun bool) Result {
	r := Result{Address: b.Address}
	inv, err := s.collect(ctx, b)
	if err != nil {
		r.Err = fmt.Errorf("read the BMC: %w", err)
		return r
	}
	m, err := s.collector.FindNode(ctx, b.Nodename, inv)
	if err != nil {
		r.Err = fmt.Errorf("find the node: %w", err)
		return r
	}
	if m == nil {
		r.Err = fmt.Errorf("no node of the collector matches the serials %v nor the host name %q:"+
			" name it in the configuration, and check the collector user is responsible for its app", inv.Serials, inv.HostName)
		return r
	}
	r.NodeID, _ = m.Node["node_id"].(string)
	r.Nodename, _ = m.Node["nodename"].(string)
	r.By = m.By
	r.Changes = Plan(m.Node, inv, s.rules)
	if dryRun || len(r.Changes) == 0 {
		return r
	}
	if err := s.collector.UpdateNode(ctx, r.NodeID, r.Changes); err != nil {
		r.Err = fmt.Errorf("update the node: %w", err)
		return r
	}
	r.Applied = true
	return r
}
