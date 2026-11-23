package bmc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultDiscoveryMax is the count of addresses a discovery probes at most.
const DefaultDiscoveryMax = 1024

type (
	// DiscoveryTask is a range of addresses to probe, as the collector gives
	// it: the BMC found are declared there.
	DiscoveryTask struct {
		ID        int    `json:"id"`
		Addresses string `json:"addresses"`
		Scheme    string `json:"scheme"`
		Port      int    `json:"port"`
		Insecure  bool   `json:"insecure"`
	}

	// Found is a BMC a discovery found: its address as it is to be declared,
	// and what its service root tells of it.
	Found struct {
		Address string `json:"address"`
		Vendor  string `json:"vendor"`
		Product string `json:"product"`
	}
)

// ExpandAddresses returns the addresses of a range: a comma separated list
// of addresses, CIDR networks (10.0.0.0/24, the network and broadcast
// addresses of an IPv4 network of more than 2 addresses left out) and
// intervals (10.0.0.10-10.0.0.40). An error beyond maxAddrs addresses.
func ExpandAddresses(spec string, maxAddrs int) ([]netip.Addr, error) {
	var l []netip.Addr
	add := func(a netip.Addr) error {
		if len(l) >= maxAddrs {
			return fmt.Errorf("more than %d addresses", maxAddrs)
		}
		l = append(l, a)
		return nil
	}
	for _, part := range strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == ';' }) {
		switch {
		case strings.Contains(part, "/"):
			p, err := netip.ParsePrefix(part)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", part, err)
			}
			p = p.Masked()
			bits := p.Addr().BitLen() - p.Bits()
			if bits > 30 || (1<<bits) > maxAddrs+2 {
				return nil, fmt.Errorf("%s: more than %d addresses", part, maxAddrs)
			}
			first, last := p.Addr(), lastOf(p)
			if p.Addr().Is4() && bits > 1 {
				// the network and broadcast addresses
				first, last = first.Next(), last.Prev()
			}
			for a := first; a.IsValid() && a.Compare(last) <= 0; a = a.Next() {
				if err := add(a); err != nil {
					return nil, err
				}
			}
		case strings.Contains(part, "-"):
			from, to, _ := strings.Cut(part, "-")
			first, err := netip.ParseAddr(strings.TrimSpace(from))
			if err != nil {
				return nil, fmt.Errorf("%s: %w", part, err)
			}
			last, err := netip.ParseAddr(strings.TrimSpace(to))
			if err != nil {
				return nil, fmt.Errorf("%s: %w", part, err)
			}
			if first.BitLen() != last.BitLen() || first.Compare(last) > 0 {
				return nil, fmt.Errorf("%s: not an interval", part)
			}
			for a := first; a.IsValid() && a.Compare(last) <= 0; a = a.Next() {
				if err := add(a); err != nil {
					return nil, err
				}
			}
		default:
			a, err := netip.ParseAddr(part)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", part, err)
			}
			if err := add(a); err != nil {
				return nil, err
			}
		}
	}
	if len(l) == 0 {
		return nil, errors.New("no address")
	}
	return l, nil
}

// lastOf returns the last address of a network.
func lastOf(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - uint(i%8))
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// DiscoveryAddress returns the address a BMC found at addr is declared with:
// the bare address for https on 443, else with the scheme and the port.
func DiscoveryAddress(scheme string, addr netip.Addr, port int) string {
	host := addr.String()
	if addr.Is6() {
		host = "[" + host + "]"
	}
	if scheme == "https" && port == 443 {
		return host
	}
	return scheme + "://" + host + ":" + strconv.Itoa(port)
}

// Probe reads the service root of the Redfish service at base, which a BMC
// serves without credentials, and returns the HPE or Dell BMC it tells of;
// nil for no Redfish service or another vendor.
func Probe(ctx context.Context, c *http.Client, base string) (*Found, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/redfish/v1/", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, nil
	}
	var root struct {
		RedfishVersion string                     `json:"RedfishVersion"`
		Vendor         string                     `json:"Vendor"`
		Product        string                     `json:"Product"`
		Oem            map[string]json.RawMessage `json:"Oem"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&root); err != nil || root.RedfishVersion == "" {
		return nil, nil
	}
	vendor := root.Vendor
	if vendor == "" {
		for k := range root.Oem {
			switch strings.ToLower(k) {
			case "hpe", "hp":
				vendor = "HPE"
			case "dell":
				vendor = "Dell"
			}
		}
	}
	switch v := strings.ToLower(vendor); {
	case strings.Contains(v, "hp"):
		vendor = "HPE"
	case strings.Contains(v, "dell"):
		vendor = "Dell"
	default:
		return nil, nil
	}
	return &Found{Vendor: vendor, Product: root.Product}, nil
}

// Discover probes the addresses of a task, concurrency at a time, each
// within timeout, and returns the HPE and Dell BMC found and the count of
// addresses probed.
func Discover(ctx context.Context, t DiscoveryTask, maxAddrs, concurrency int, timeout time.Duration) ([]Found, int, error) {
	addrs, err := ExpandAddresses(t.Addresses, maxAddrs)
	if err != nil {
		return nil, 0, err
	}
	scheme, port := t.Scheme, t.Port
	if scheme == "" {
		scheme = "https"
	}
	if port == 0 {
		port = map[string]int{"http": 80}[scheme]
		if port == 0 {
			port = 443
		}
	}
	c, err := httpClient(TLSOptions{Insecure: t.Insecure}, timeout)
	if err != nil {
		return nil, 0, err
	}
	var (
		mu    sync.Mutex
		found []Found
		wg    sync.WaitGroup
		sem   = make(chan struct{}, max(concurrency, 1))
	)
	for _, a := range addrs {
		wg.Add(1)
		go func(a netip.Addr) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			host := a.String()
			if a.Is6() {
				host = "[" + host + "]"
			}
			f, err := Probe(ctx, c, scheme+"://"+host+":"+strconv.Itoa(port))
			if err != nil || f == nil {
				return
			}
			f.Address = DiscoveryAddress(scheme, a, port)
			mu.Lock()
			found = append(found, *f)
			mu.Unlock()
		}(a)
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, len(addrs), err
	}
	sort.Slice(found, func(i, j int) bool { return found[i].Address < found[j].Address })
	return found, len(addrs), nil
}
