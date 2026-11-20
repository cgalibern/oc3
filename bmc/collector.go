package bmc

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type (
	// CollectorClient reads and changes the nodes through the REST API of the
	// collector, as a user responsible for them, NodeManager.
	CollectorClient struct {
		api      string
		user     string
		password string
		token    string
		http     *http.Client
	}

	// Match is the node of the collector a BMC is the controller of, and how
	// it was found.
	Match struct {
		Node map[string]any
		By   string
	}
)

// NewCollectorClient returns a client of the collector at url (its API is
// <url>/api), authenticated by a bearer token, or else by basic auth.
func NewCollectorClient(baseURL, user, password, token string, o TLSOptions, timeout time.Duration) (*CollectorClient, error) {
	c, err := httpClient(o, timeout)
	if err != nil {
		return nil, err
	}
	api := strings.TrimRight(baseURL, "/")
	if !strings.HasSuffix(api, "/api") {
		api += "/api"
	}
	return &CollectorClient{api: api, user: user, password: password, token: token, http: c}, nil
}

func (c *CollectorClient) do(ctx context.Context, method, path string, body any, v any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.api+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	switch {
	case c.token != "":
		req.Header.Set("Authorization", "Bearer "+c.token)
	case c.user != "":
		req.SetBasicAuth(c.user, c.password)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var problem struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(b, &problem)
		if problem.Text == "" {
			problem.Text = strings.TrimSpace(string(b))
		}
		return fmt.Errorf("%s %s: %s: %s", method, strings.SplitN(path, "?", 2)[0], resp.Status, problem.Text)
	}
	if v != nil {
		return json.Unmarshal(b, v)
	}
	return nil
}

// nodesWhere returns the nodes whose prop equals value, with the properties
// the rules read.
func (c *CollectorClient) nodesWhere(ctx context.Context, prop, value string) ([]map[string]any, error) {
	q := url.Values{}
	q.Set("filter", prop+":eq:"+value)
	q.Set("props", strings.Join(NodeProps(), ","))
	q.Set("limit", "2")
	var resp struct {
		Data []map[string]any `json:"data"`
	}
	if err := c.do(ctx, http.MethodGet, "/nodes?"+q.Encode(), nil, &resp); err != nil {
		return nil, err
	}
	return resp.Data, nil
}

// FindNode returns the node of the BMC: the one named in the configuration,
// else the one bearing a serial of the inventory, else the one named after
// the host name the BMC knows. nil when none or several match.
func (c *CollectorClient) FindNode(ctx context.Context, nodename string, inv *Inventory) (*Match, error) {
	one := func(by, prop, value string) (*Match, error) {
		l, err := c.nodesWhere(ctx, prop, value)
		switch {
		case err != nil:
			return nil, err
		case len(l) > 1:
			return nil, fmt.Errorf("several nodes have the %s %s", prop, value)
		case len(l) == 1:
			return &Match{Node: l[0], By: by}, nil
		}
		return nil, nil
	}
	if nodename != "" {
		m, err := one("configuration", "nodename", nodename)
		if err == nil && m == nil {
			err = fmt.Errorf("no node %s in the collector", nodename)
		}
		return m, err
	}
	for _, serial := range inv.Serials {
		if m, err := one("serial "+serial, "serial", serial); err != nil || m != nil {
			return m, err
		}
	}
	if host := strings.TrimSpace(inv.HostName); host != "" {
		if m, err := one("host name", "nodename", host); err != nil || m != nil {
			return m, err
		}
		if short, _, found := strings.Cut(host, "."); found {
			if m, err := one("host name", "nodename", short); err != nil || m != nil {
				return m, err
			}
		}
	}
	return nil, nil
}

// UpdateNode sets the properties of the changes on the node.
func (c *CollectorClient) UpdateNode(ctx context.Context, nodeID string, changes []Change) error {
	body := make(map[string]any, len(changes))
	for _, ch := range changes {
		if ch.Field == FieldPowerSupplyNb {
			n, err := strconv.Atoi(ch.To)
			if err != nil {
				return fmt.Errorf("%s: %w", ch.Field, err)
			}
			body[ch.Field] = n
			continue
		}
		body[ch.Field] = ch.To
	}
	return c.do(ctx, http.MethodPost, "/nodes/"+url.PathEscape(nodeID), body, nil)
}
