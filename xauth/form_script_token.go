package xauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-redis/redis/v8"
	"github.com/shaj13/go-guardian/v2/auth"
)

// A script output calling the collector API does it with a token of its
// own, the submitter's: the server issues it as the script starts, with the
// teams of the submitter then, and revokes it as the script ends, its life
// bounded by the timeout of the script anyway. Only its digest is stored.
// It does not open what could make it last or widen it: the sign-in and
// the tokens, the passwords and identities, the impersonation, the safe,
// the scripts and the connectors.

// FormScriptTokenPrefix starts a token of a script, telling it from the
// bearer tokens of OpenID Connect.
const FormScriptTokenPrefix = "oc3fs_"

// AuthSourceFormScript is the auth source of a script token.
const AuthSourceFormScript = "form_script"

// XFormResultsID is the extension of a script token naming the results of the
// submission it runs for.
const XFormResultsID = "form_results_id"

const formScriptTokenKeyPrefix = "oc3:form_scripts:token:"

// FormScriptGrant is what a script token stands for.
type FormScriptGrant struct {
	UserID    int64     `json:"user_id"`
	Email     string    `json:"email"`
	Roles     []string  `json:"roles"`
	ResultsID int64     `json:"results_id"`
	Script    string    `json:"script"`
	Expires   time.Time `json:"expires"`
}

func formScriptTokenKey(token string) string {
	sum := sha256.Sum256([]byte(token))
	return formScriptTokenKeyPrefix + hex.EncodeToString(sum[:])
}

// IssueFormScriptToken stores a new token of the grant, valid for ttl, and
// returns it.
func IssueFormScriptToken(ctx context.Context, r *redis.Client, g FormScriptGrant, ttl time.Duration) (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	token := FormScriptTokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	g.Expires = time.Now().Add(ttl)
	v, err := json.Marshal(g)
	if err != nil {
		return "", err
	}
	if err := r.Set(ctx, formScriptTokenKey(token), v, ttl).Err(); err != nil {
		return "", err
	}
	return token, nil
}

// RevokeFormScriptToken ends a token.
func RevokeFormScriptToken(ctx context.Context, r *redis.Client, token string) error {
	return r.Del(ctx, formScriptTokenKey(token)).Err()
}

// formScriptDenied are the routes a script token does not open, after /api.
var formScriptDenied = regexp.MustCompile(`^/(auth|safe|form_scripts|form_scripts_import|form_connectors|oidc|realtime)(/|$)|^/users/[^/]+/(password|identities|impersonate|hidden_menu_entries)(/|$)`)

// FormScriptDenied tells whether a script token is refused the path of the
// API, without its /api prefix.
func FormScriptDenied(path string) bool { return formScriptDenied.MatchString(path) }

type formScriptToken struct {
	redis *redis.Client
	db    *sql.DB
}

// NewFormScriptToken is the strategy of the tokens of the scripts.
func NewFormScriptToken(r *redis.Client, db *sql.DB) auth.Strategy {
	return &formScriptToken{redis: r, db: db}
}

func (s *formScriptToken) Authenticate(ctx context.Context, r *http.Request) (auth.Info, error) {
	scheme, raw, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	raw = strings.TrimSpace(raw)
	if !ok || !strings.EqualFold(scheme, "Bearer") || !strings.HasPrefix(raw, FormScriptTokenPrefix) {
		return nil, errors.New("no form script token")
	}
	b, err := s.redis.Get(ctx, formScriptTokenKey(raw)).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, errors.New("invalid form script token")
	} else if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	var g FormScriptGrant
	if err := json.Unmarshal(b, &g); err != nil || time.Now().After(g.Expires) {
		return nil, errors.New("invalid form script token")
	}
	if FormScriptDenied(strings.TrimPrefix(r.URL.Path, "/api")) {
		return nil, errors.New("a form script token does not open this route")
	}
	if r.Header.Get("OC3-Impersonate") != "" {
		return nil, errors.New("a form script token does not impersonate")
	}
	// the account is still there, not locked
	var email string
	var key sql.NullString
	err = s.db.QueryRowContext(ctx, queryUserByID, g.UserID).Scan(&email, &key)
	if errors.Is(err, sql.ErrNoRows) || lockedKey(key) {
		return nil, errors.New("account locked")
	} else if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return userInfo(ctx, s.db, g.UserID, email, AuthSourceFormScript, g.Roles, map[string]string{
		XExpires:       g.Expires.UTC().Format(time.RFC3339),
		XFormResultsID: strconv.FormatInt(g.ResultsID, 10),
	}), nil
}
