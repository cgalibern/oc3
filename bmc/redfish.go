// Package bmc reads the inventory of the servers from their management
// controllers (HPE iLO, Dell iDRAC) by Redfish, and completes the properties
// of their nodes in the collector through its REST API. It is independent of
// the collector: see the oc3-bmc command and README.md.
package bmc

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// ErrUnauthorized is a BMC refusing the credentials.
var ErrUnauthorized = errors.New("check the credentials of the BMC")

// ErrNotFound is a resource the BMC does not serve, though it may link it.
var ErrNotFound = errors.New("not found")

// sessionsPath is the collection of the Redfish sessions, at the same place on
// the iLO and the iDRAC.
const sessionsPath = "/redfish/v1/SessionService/Sessions"

// DefaultRetries is the count of the tries again of a request failing for a
// passing reason: a 5xx, a 429, a connection reset.
const DefaultRetries = 2

type (
	// RedfishClient reads the resources of a Redfish service, in a session
	// once Login opened one, by basic auth otherwise.
	RedfishClient struct {
		base     string
		user     string
		password string
		http     *http.Client

		// token and session are the session opened by Login: its
		// X-Auth-Token, and its resource, which Logout deletes.
		token   string
		session string

		// Retries is the count of the tries again of a request failing for
		// a passing reason, Backoff the wait before the first, doubled
		// after.
		Retries int
		Backoff time.Duration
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
// default), authenticated by basic auth until Login opens a session.
func NewRedfishClient(address, user, password string, o TLSOptions, timeout time.Duration) (*RedfishClient, error) {
	base := strings.TrimRight(address, "/")
	if !strings.Contains(base, "://") {
		base = "https://" + base
	}
	c, err := httpClient(o, timeout)
	if err != nil {
		return nil, err
	}
	return &RedfishClient{base: base, user: user, password: password, http: c,
		Retries: DefaultRetries, Backoff: time.Second}, nil
}

// Login opens a Redfish session, its token authenticating the next requests:
// the BMC checks the password once rather than at each request (an iLO opens
// a session of its own for each basic auth request). A service without
// session service keeps the basic auth. Logout closes the session: a BMC accepts a
// few of them at a time only. ErrUnauthorized when the BMC refuses the
// credentials.
func (c *RedfishClient) Login(ctx context.Context) error {
	if c.user == "" {
		return nil
	}
	body, _ := json.Marshal(map[string]string{"UserName": c.user, "Password": c.password})
	var resp *http.Response
	err := c.retry(ctx, func() (bool, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+sessionsPath, bytes.NewReader(body))
		if err != nil {
			return false, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json")
		req.Header.Set("OData-Version", "4.0")
		r, err := c.http.Do(req)
		if err != nil {
			return transientNetError(err), err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
		_ = r.Body.Close()
		if retry, wait := transientStatus(r); retry {
			return true, waitError{status: r.Status, wait: wait}
		}
		resp = r
		return false, nil
	})
	if err != nil {
		return fmt.Errorf("open a session: %w", err)
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return fmt.Errorf("open a session: %s: %w", resp.Status, ErrUnauthorized)
	case resp.StatusCode/100 == 2 && resp.Header.Get("X-Auth-Token") != "":
		c.token = resp.Header.Get("X-Auth-Token")
		c.session = c.path(resp.Header.Get("Location"))
	}
	// no session service (404, 405, 501...), or no token: basic auth
	return nil
}

// Logout closes the session Login opened, if any, within a few seconds
// whatever ctx: a session left open counts against the few a BMC accepts
// until it times out.
func (c *RedfishClient) Logout(ctx context.Context) {
	if c.token == "" || c.session == "" {
		c.token, c.session = "", ""
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if req, err := http.NewRequestWithContext(ctx, http.MethodDelete, c.base+c.session, nil); err == nil {
		req.Header.Set("X-Auth-Token", c.token)
		if r, err := c.http.Do(req); err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
			_ = r.Body.Close()
		}
	}
	c.token, c.session = "", ""
}

// path returns the path of a link the BMC gives, an absolute url or a path.
func (c *RedfishClient) path(link string) string {
	if u, err := url.Parse(link); err == nil && u.IsAbs() {
		return u.RequestURI()
	}
	return link
}

// Get reads the resource at path, an absolute path such as /redfish/v1/Systems,
// into v. A request failing for a passing reason is tried again; a session
// token the BMC no longer knows is replaced by a new session, once.
func (c *RedfishClient) Get(ctx context.Context, path string, v any) error {
	b, err := c.get(ctx, path)
	if errors.Is(err, ErrUnauthorized) && c.token != "" {
		// the session expired, or the BMC was reset: a new one
		c.token, c.session = "", ""
		if err := c.Login(ctx); err != nil {
			return err
		}
		b, err = c.get(ctx, path)
	}
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	return nil
}

func (c *RedfishClient) get(ctx context.Context, path string) ([]byte, error) {
	var b []byte
	err := c.retry(ctx, func() (bool, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
		if err != nil {
			return false, err
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("OData-Version", "4.0")
		switch {
		case c.token != "":
			req.Header.Set("X-Auth-Token", c.token)
		case c.user != "":
			req.SetBasicAuth(c.user, c.password)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return transientNetError(err), err
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		if err != nil {
			return transientNetError(err), fmt.Errorf("GET %s: %w", path, err)
		}
		if retry, wait := transientStatus(resp); retry {
			return true, waitError{status: "GET " + path + ": " + resp.Status, wait: wait}
		}
		switch {
		case resp.StatusCode == http.StatusUnauthorized:
			return false, fmt.Errorf("GET %s: %s: %w", path, resp.Status, ErrUnauthorized)
		case resp.StatusCode == http.StatusNotFound:
			return false, fmt.Errorf("GET %s: %s: %w", path, resp.Status, ErrNotFound)
		case resp.StatusCode != http.StatusOK:
			return false, fmt.Errorf("GET %s: %s", path, resp.Status)
		}
		b = body
		return false, nil
	})
	return b, err
}

// waitError is a passing failure, and the wait the BMC asked before trying
// again (Retry-After), 0 for the default backoff.
type waitError struct {
	status string
	wait   time.Duration
}

func (e waitError) Error() string { return e.status }

// retry runs try until it succeeds, fails for good, or failed for a passing
// reason Retries times, waiting Backoff, then twice as long, or what the BMC
// asked, at most 30s.
func (c *RedfishClient) retry(ctx context.Context, try func() (again bool, err error)) error {
	wait := c.Backoff
	for attempt := 0; ; attempt++ {
		again, err := try()
		if err == nil || !again || attempt >= c.Retries || ctx.Err() != nil {
			return err
		}
		d := wait
		var we waitError
		if errors.As(err, &we) && we.wait > 0 {
			d = we.wait
		}
		d = min(d, 30*time.Second)
		select {
		case <-ctx.Done():
			return err
		case <-time.After(d):
		}
		wait *= 2
	}
}

// transientStatus returns whether a response is a passing failure, a 429 or
// a 5xx but 501, and the wait its Retry-After asks.
func transientStatus(r *http.Response) (bool, time.Duration) {
	switch r.StatusCode {
	case http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
	default:
		return false, 0
	}
	if s, err := strconv.Atoi(strings.TrimSpace(r.Header.Get("Retry-After"))); err == nil && s > 0 {
		return true, time.Duration(s) * time.Second
	}
	return true, 0
}

// transientNetError returns whether a request failed for a passing network
// reason: the connection reset or closed in the middle. A BMC refusing the
// connection or not answering in time is not tried again: the read of an
// unreachable BMC would wait as many timeouts.
func transientNetError(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, io.ErrUnexpectedEOF) ||
		(errors.Is(err, io.EOF) && !errors.Is(err, context.DeadlineExceeded))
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
