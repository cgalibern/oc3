package xauth

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/go-redis/redis/v8"
)

func TestFormScriptDenied(t *testing.T) {
	for path, denied := range map[string]bool{
		"/auth/info":                  true,
		"/auth":                       true,
		"/safe/files":                 true,
		"/form_scripts":               true,
		"/form_scripts/x":             true,
		"/form_scripts_import":        true,
		"/form_connectors/1":          true,
		"/users/12/password":          true,
		"/users/self/identities/3":    true,
		"/users/12/impersonate":       true,
		"/nodes":                      false,
		"/users/12":                   false,
		"/form_output_results/3":      false,
		"/forms/12":                   false,
		"/authors":                    false,
		"/form_scripts_runners_typo/": false,
	} {
		if got := FormScriptDenied(path); got != denied {
			t.Errorf("%s: denied %v, want %v", path, got, denied)
		}
	}
}

// The checks a token passes before the account is read: it is known, not
// revoked, its route open to it, no impersonation.
func TestFormScriptToken(t *testing.T) {
	mr := miniredis.RunT(t)
	r := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	ctx := context.Background()
	token, err := IssueFormScriptToken(ctx, r, FormScriptGrant{UserID: 3, Email: "a@b", Roles: []string{"Everybody"}}, time.Minute)
	if err != nil || !strings.HasPrefix(token, FormScriptTokenPrefix) {
		t.Fatalf("%q %v", token, err)
	}
	// only the digest is stored
	for _, k := range mr.Keys() {
		if strings.Contains(k, strings.TrimPrefix(token, FormScriptTokenPrefix)) {
			t.Errorf("the token is a key: %s", k)
		}
	}
	if ttl := mr.TTL(formScriptTokenKey(token)); ttl <= 0 || ttl > time.Minute {
		t.Errorf("ttl %s", ttl)
	}
	s := NewFormScriptToken(r, nil)
	try := func(path, tok string, impersonate bool) error {
		req := httptest.NewRequest("GET", "/api"+path, nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		if impersonate {
			req.Header.Set("OC3-Impersonate", "1")
		}
		_, err := s.Authenticate(ctx, req)
		return err
	}
	if err := try("/nodes", "oidc-jwt", false); err == nil || !strings.Contains(err.Error(), "no form script token") {
		t.Errorf("an OIDC bearer: %v", err)
	}
	if err := try("/nodes", FormScriptTokenPrefix+"nope", false); err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Errorf("unknown: %v", err)
	}
	if err := try("/auth/info", token, false); err == nil || !strings.Contains(err.Error(), "route") {
		t.Errorf("denied route: %v", err)
	}
	if err := try("/nodes", token, true); err == nil || !strings.Contains(err.Error(), "impersonate") {
		t.Errorf("impersonation: %v", err)
	}
	if err := RevokeFormScriptToken(ctx, r, token); err != nil {
		t.Fatal(err)
	}
	if err := try("/nodes", token, false); err == nil || !strings.Contains(err.Error(), "invalid") {
		t.Errorf("revoked: %v", err)
	}
}
