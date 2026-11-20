// Package bmc reads the inventory of the servers from their management
// controllers (HPE iLO, Dell iDRAC) by Redfish, and completes the properties
// of their nodes in the collector through its REST API. It is independent of
// the collector: see the oc3-bmc command and README.md.
package bmc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// ErrUnauthorized is a BMC refusing the credentials.
var ErrUnauthorized = errors.New("check the credentials of the BMC")

// ErrNotFound is a resource the BMC does not serve, though it may link it.
var ErrNotFound = errors.New("not found")

type (
	// RedfishClient reads the resources of a Redfish service.
	RedfishClient struct {
		base     string
		user     string
		password string
		http     *http.Client
	}

	// TLSOptions are the TLS settings of a connection: a BMC usually serves a
	// self-signed certificate.
	TLSOptions struct {
		Insecure bool
		CAFile   string
	}

	// odataID is a link to a resource.
	odataID struct {
		ID string `json:"@odata.id"`
	}
)

// httpClient returns a client with the TLS options and the timeout.
func httpClient(o TLSOptions, timeout time.Duration) (*http.Client, error) {
	cfg := &tls.Config{InsecureSkipVerify: o.Insecure} //nolint:gosec // opt-in, for the self-signed BMC certificates
	if o.CAFile != "" {
		b, err := os.ReadFile(o.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(b) {
			return nil, fmt.Errorf("%s: no certificate found", o.CAFile)
		}
		cfg.RootCAs = pool
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = cfg
	return &http.Client{Transport: transport, Timeout: timeout}, nil
}

// NewRedfishClient returns a client of the Redfish service at address, a
// host name or an address, optionally with a scheme and a port (https by
// default), authenticated by basic auth.
func NewRedfishClient(address, user, password string, o TLSOptions, timeout time.Duration) (*RedfishClient, error) {
	base := strings.TrimRight(address, "/")
	if !strings.Contains(base, "://") {
		base = "https://" + base
	}
	c, err := httpClient(o, timeout)
	if err != nil {
		return nil, err
	}
	return &RedfishClient{base: base, user: user, password: password, http: c}, nil
}

// Get reads the resource at path, an absolute path such as /redfish/v1/Systems,
// into v.
func (c *RedfishClient) Get(ctx context.Context, path string, v any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("OData-Version", "4.0")
	if c.user != "" {
		req.SetBasicAuth(c.user, c.password)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return fmt.Errorf("GET %s: %s: %w", path, resp.Status, ErrUnauthorized)
	case resp.StatusCode == http.StatusNotFound:
		return fmt.Errorf("GET %s: %s: %w", path, resp.Status, ErrNotFound)
	case resp.StatusCode != http.StatusOK:
		return fmt.Errorf("GET %s: %s", path, resp.Status)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	return nil
}

// members returns the links of the members of the collection at path.
func (c *RedfishClient) members(ctx context.Context, path string) ([]string, error) {
	var col struct {
		Members []odataID `json:"Members"`
	}
	if err := c.Get(ctx, path, &col); err != nil {
		return nil, err
	}
	l := make([]string, 0, len(col.Members))
	for _, m := range col.Members {
		if m.ID != "" {
			l = append(l, m.ID)
		}
	}
	return l, nil
}
