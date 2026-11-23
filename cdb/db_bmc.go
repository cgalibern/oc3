package cdb

import (
	"context"
	"crypto/md5"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

type (
	// BMCPoller is an oc3-bmc instance, signing in as the user UserID.
	BMCPoller struct {
		ID        int64
		Name      string
		Site      string
		UserID    int64
		UserEmail string
		Version   string
		LastSeen  *time.Time
		Created   time.Time
		Updated   time.Time
	}

	// BMCCredential is a credentials profile of BMC, its password sealed.
	BMCCredential struct {
		ID        int64
		Name      string
		Username  string
		Secrets   *SealedSecret
		UpdatedBy string
		Created   time.Time
		Updated   time.Time
	}

	// BMCEndpoint is a BMC to read, with the names of its node, credentials
	// profile and poller.
	BMCEndpoint struct {
		ID               int64
		Address          string
		NodeID           string
		Nodename         string
		NodeApp          string
		CredentialID     *int64
		CredentialName   string
		PollerID         *int64
		PollerName       string
		Insecure         bool
		State            string
		LastError        string
		LastCollect      *time.Time
		RefreshRequested *time.Time
		Approved         bool
		// Health is the worst health of the components, "" until read.
		Health     string
		LastHealth *time.Time
		// LastEvents is the last read of the logs of events.
		LastEvents *time.Time
		CreatedBy  string
		Created    time.Time
		Updated    time.Time
	}

	// BMCTask is a BMC a poller has to read now, and what of it.
	BMCTask struct {
		BMCEndpoint
		Inventory bool
		Health    bool
		Events    bool
	}

	// BMCHealth is the last health of the components of a BMC, as JSON.
	BMCHealth struct {
		EndpointID int64
		Components string
		Changed    time.Time
	}

	// BMCInventory is the last inventory of a BMC, as JSON.
	BMCInventory struct {
		EndpointID int64
		NodeID     string
		Inventory  string
		Collected  time.Time
	}

	// NodeFieldSource is who wrote a property of a node last.
	NodeFieldSource struct {
		Field   string
		Source  string
		Detail  string
		Updated time.Time
	}
)

// The states of a BMC endpoint.
const (
	BMCStateNew         = "new"
	BMCStateOK          = "ok"
	BMCStatePending     = "pending"
	BMCStateUnreachable = "unreachable"
	BMCStateAuthFailed  = "auth_failed"
	BMCStateError       = "error"
	BMCStateUnmatched   = "unmatched"
	BMCStateAmbiguous   = "ambiguous"
	BMCStateMismatch    = "mismatch"
)

// The sources of a node property.
const (
	FieldSourceAgent = "agent"
	FieldSourceBMC   = "bmc"
	FieldSourceUser  = "user"
)

// ErrBMCDuplicate is a name or an address taken already.
var ErrBMCDuplicate = errors.New("already exists")

func nullTime(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	v := t.Time
	return &v
}

func nullInt(v sql.NullInt64) *int64 {
	if !v.Valid {
		return nil
	}
	n := v.Int64
	return &n
}

// --- pollers

const bmcPollerSelect = "SELECT p.id, p.name, p.site, p.user_id, COALESCE(u.email, ''), p.version, p.last_seen, p.created, p.updated" +
	" FROM bmc_pollers p LEFT JOIN auth_user u ON u.id = p.user_id"

func (oDb *DB) bmcPollers(ctx context.Context, where string, args ...any) ([]BMCPoller, error) {
	rows, err := oDb.DB.QueryContext(ctx, bmcPollerSelect+" "+where, args...)
	if err != nil {
		return nil, fmt.Errorf("bmcPollers: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var l []BMCPoller
	for rows.Next() {
		var (
			p    BMCPoller
			seen sql.NullTime
		)
		if err := rows.Scan(&p.ID, &p.Name, &p.Site, &p.UserID, &p.UserEmail, &p.Version, &seen, &p.Created, &p.Updated); err != nil {
			return nil, fmt.Errorf("bmcPollers: %w", err)
		}
		p.LastSeen = nullTime(seen)
		l = append(l, p)
	}
	return l, rows.Err()
}

// BMCPollers returns the pollers by name.
func (oDb *DB) BMCPollers(ctx context.Context) ([]BMCPoller, error) {
	return oDb.bmcPollers(ctx, "ORDER BY p.name")
}

// BMCPoller returns the poller id, nil when none.
func (oDb *DB) BMCPoller(ctx context.Context, id int64) (*BMCPoller, error) {
	l, err := oDb.bmcPollers(ctx, "WHERE p.id = ?", id)
	if err != nil || len(l) == 0 {
		return nil, err
	}
	return &l[0], nil
}

// BMCPollerByUserID returns the poller signing in as the user, nil when none.
func (oDb *DB) BMCPollerByUserID(ctx context.Context, userID int64) (*BMCPoller, error) {
	l, err := oDb.bmcPollers(ctx, "WHERE p.user_id = ?", userID)
	if err != nil || len(l) == 0 {
		return nil, err
	}
	return &l[0], nil
}

// InsertBMCPoller creates a poller and returns its id.
func (oDb *DB) InsertBMCPoller(ctx context.Context, name, site string, userID int64) (int64, error) {
	r, err := oDb.ExecContext(ctx, "INSERT INTO bmc_pollers (name, site, user_id, created, updated) VALUES (?, ?, ?, NOW(), NOW())",
		name, site, userID)
	if isDuplicate(err) {
		return 0, ErrBMCDuplicate
	} else if err != nil {
		return 0, fmt.Errorf("InsertBMCPoller: %w", err)
	}
	oDb.SetChange("bmc_pollers")
	return r.LastInsertId()
}

// UpdateBMCPoller changes the name, the site and the user of a poller.
func (oDb *DB) UpdateBMCPoller(ctx context.Context, id int64, name, site string, userID int64) error {
	_, err := oDb.ExecContext(ctx, "UPDATE bmc_pollers SET name = ?, site = ?, user_id = ?, updated = NOW() WHERE id = ?",
		name, site, userID, id)
	if isDuplicate(err) {
		return ErrBMCDuplicate
	} else if err != nil {
		return fmt.Errorf("UpdateBMCPoller: %w", err)
	}
	oDb.SetChange("bmc_pollers")
	return nil
}

// DeleteBMCPoller deletes a poller, its BMC left unassigned.
func (oDb *DB) DeleteBMCPoller(ctx context.Context, id int64) (bool, error) {
	if _, err := oDb.ExecContext(ctx, "UPDATE bmc_endpoints SET poller_id = NULL WHERE poller_id = ?", id); err != nil {
		return false, fmt.Errorf("DeleteBMCPoller: %w", err)
	}
	if _, err := oDb.ExecContext(ctx, "UPDATE bmc_discoveries SET poller_id = NULL WHERE poller_id = ?", id); err != nil {
		return false, fmt.Errorf("DeleteBMCPoller: %w", err)
	}
	n, err := oDb.execCountContext(ctx, "DELETE FROM bmc_pollers WHERE id = ?", id)
	if err != nil {
		return false, fmt.Errorf("DeleteBMCPoller: %w", err)
	}
	oDb.SetChange("bmc_pollers")
	return n > 0, nil
}

// TouchBMCPoller records a sign of life of a poller.
func (oDb *DB) TouchBMCPoller(ctx context.Context, id int64, version string) error {
	if _, err := oDb.ExecContext(ctx, "UPDATE bmc_pollers SET last_seen = NOW(), version = ? WHERE id = ?", version, id); err != nil {
		return fmt.Errorf("TouchBMCPoller: %w", err)
	}
	return nil
}

// --- credentials

func (oDb *DB) bmcCredentials(ctx context.Context, where string, args ...any) ([]BMCCredential, error) {
	rows, err := oDb.DB.QueryContext(ctx, "SELECT id, name, username, secrets, secrets_key_id, secrets_wrapped_key, updated_by, created, updated"+
		" FROM bmc_credentials "+where, args...)
	if err != nil {
		return nil, fmt.Errorf("bmcCredentials: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var l []BMCCredential
	for rows.Next() {
		var (
			c       BMCCredential
			content []byte
			keyID   sql.NullString
			wrapped []byte
		)
		if err := rows.Scan(&c.ID, &c.Name, &c.Username, &content, &keyID, &wrapped, &c.UpdatedBy, &c.Created, &c.Updated); err != nil {
			return nil, fmt.Errorf("bmcCredentials: %w", err)
		}
		if content != nil && keyID.Valid {
			c.Secrets = &SealedSecret{Content: content, KeyID: keyID.String, WrappedKey: wrapped}
		}
		l = append(l, c)
	}
	return l, rows.Err()
}

// BMCCredentials returns the credentials profiles by name.
func (oDb *DB) BMCCredentials(ctx context.Context) ([]BMCCredential, error) {
	return oDb.bmcCredentials(ctx, "ORDER BY name")
}

// BMCCredential returns the credentials profile id, nil when none.
func (oDb *DB) BMCCredential(ctx context.Context, id int64) (*BMCCredential, error) {
	l, err := oDb.bmcCredentials(ctx, "WHERE id = ?", id)
	if err != nil || len(l) == 0 {
		return nil, err
	}
	return &l[0], nil
}

// InsertBMCCredential creates a credentials profile, its password sealed
// after, as the label of the seal holds the id.
func (oDb *DB) InsertBMCCredential(ctx context.Context, name, username, by string) (int64, error) {
	r, err := oDb.ExecContext(ctx, "INSERT INTO bmc_credentials (name, username, updated_by, created, updated) VALUES (?, ?, ?, NOW(), NOW())",
		name, username, by)
	if isDuplicate(err) {
		return 0, ErrBMCDuplicate
	} else if err != nil {
		return 0, fmt.Errorf("InsertBMCCredential: %w", err)
	}
	oDb.SetChange("bmc_credentials")
	return r.LastInsertId()
}

// UpdateBMCCredential changes the name and the user of a profile, and its
// sealed password when secrets is not nil.
func (oDb *DB) UpdateBMCCredential(ctx context.Context, id int64, name, username, by string, secrets *SealedSecret) error {
	query := "UPDATE bmc_credentials SET name = ?, username = ?, updated_by = ?, updated = NOW()"
	args := []any{name, username, by}
	if secrets != nil {
		query += ", secrets = ?, secrets_key_id = ?, secrets_wrapped_key = ?"
		args = append(args, secrets.Content, secrets.KeyID, secrets.WrappedKey)
	}
	args = append(args, id)
	_, err := oDb.ExecContext(ctx, query+" WHERE id = ?", args...)
	if isDuplicate(err) {
		return ErrBMCDuplicate
	} else if err != nil {
		return fmt.Errorf("UpdateBMCCredential: %w", err)
	}
	oDb.SetChange("bmc_credentials")
	return nil
}

// DeleteBMCCredential deletes a profile, its BMC left without credentials.
func (oDb *DB) DeleteBMCCredential(ctx context.Context, id int64) (bool, error) {
	if _, err := oDb.ExecContext(ctx, "UPDATE bmc_endpoints SET credential_id = NULL WHERE credential_id = ?", id); err != nil {
		return false, fmt.Errorf("DeleteBMCCredential: %w", err)
	}
	if _, err := oDb.ExecContext(ctx, "UPDATE bmc_discoveries SET credential_id = NULL WHERE credential_id = ?", id); err != nil {
		return false, fmt.Errorf("DeleteBMCCredential: %w", err)
	}
	n, err := oDb.execCountContext(ctx, "DELETE FROM bmc_credentials WHERE id = ?", id)
	if err != nil {
		return false, fmt.Errorf("DeleteBMCCredential: %w", err)
	}
	oDb.SetChange("bmc_credentials")
	return n > 0, nil
}

// --- endpoints

const bmcEndpointSelect = "SELECT e.id, e.address, COALESCE(e.node_id, ''), COALESCE(n.nodename, ''), COALESCE(n.app, '')," +
	" e.credential_id, COALESCE(c.name, ''), e.poller_id, COALESCE(p.name, ''), e.insecure, e.state, COALESCE(e.last_error, '')," +
	" e.last_collect, e.refresh_requested, e.approved, e.health, e.last_health, e.last_events, e.created_by, e.created, e.updated" +
	" FROM bmc_endpoints e" +
	" LEFT JOIN nodes n ON n.node_id = e.node_id" +
	" LEFT JOIN bmc_credentials c ON c.id = e.credential_id" +
	" LEFT JOIN bmc_pollers p ON p.id = e.poller_id"

func (oDb *DB) bmcEndpoints(ctx context.Context, where string, args ...any) ([]BMCEndpoint, error) {
	rows, err := oDb.DB.QueryContext(ctx, bmcEndpointSelect+" "+where, args...)
	if err != nil {
		return nil, fmt.Errorf("bmcEndpoints: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var l []BMCEndpoint
	for rows.Next() {
		var (
			e                      BMCEndpoint
			credID, pollerID       sql.NullInt64
			lastCollect, refreshAt sql.NullTime
			lastHealth, lastEvents sql.NullTime
		)
		if err := rows.Scan(&e.ID, &e.Address, &e.NodeID, &e.Nodename, &e.NodeApp, &credID, &e.CredentialName, &pollerID, &e.PollerName,
			&e.Insecure, &e.State, &e.LastError, &lastCollect, &refreshAt, &e.Approved, &e.Health, &lastHealth, &lastEvents, &e.CreatedBy, &e.Created, &e.Updated); err != nil {
			return nil, fmt.Errorf("bmcEndpoints: %w", err)
		}
		e.CredentialID, e.PollerID = nullInt(credID), nullInt(pollerID)
		e.LastCollect, e.RefreshRequested = nullTime(lastCollect), nullTime(refreshAt)
		e.LastHealth, e.LastEvents = nullTime(lastHealth), nullTime(lastEvents)
		l = append(l, e)
	}
	return l, rows.Err()
}

// BMCEndpoints returns the BMC by address.
func (oDb *DB) BMCEndpoints(ctx context.Context) ([]BMCEndpoint, error) {
	return oDb.bmcEndpoints(ctx, "ORDER BY e.address")
}

// BMCEndpointsOfNode returns the BMC of a node.
func (oDb *DB) BMCEndpointsOfNode(ctx context.Context, nodeID string) ([]BMCEndpoint, error) {
	return oDb.bmcEndpoints(ctx, "WHERE e.node_id = ? ORDER BY e.address", nodeID)
}

// BMCEndpoint returns the BMC id, nil when none.
func (oDb *DB) BMCEndpoint(ctx context.Context, id int64) (*BMCEndpoint, error) {
	l, err := oDb.bmcEndpoints(ctx, "WHERE e.id = ?", id)
	if err != nil || len(l) == 0 {
		return nil, err
	}
	return &l[0], nil
}

// bmcInventoryDue is the condition of a BMC whose inventory is due: never
// read, read more than an interval ago, its refresh asked, or its last
// collect failed (read again at the health interval then, so that the state
// recovers soon).
const bmcInventoryDue = "(e.last_collect IS NULL OR e.refresh_requested IS NOT NULL OR e.last_collect < ? - INTERVAL ? SECOND" +
	" OR (e.state IN ('unreachable', 'auth_failed', 'error') AND ? > 0 AND e.last_collect < ? - INTERVAL ? SECOND))"

// bmcHealthDue is the condition of a BMC whose health is due, the health
// read enabled: never read, more than a health interval ago, or its refresh
// asked.
const bmcHealthDue = "(? > 0 AND (e.last_health IS NULL OR e.refresh_requested IS NOT NULL OR e.last_health < ? - INTERVAL ? SECOND))"

// bmcEventsDue is the condition of a BMC whose logs of events are due, their
// read enabled: never read, more than an events interval ago, or its refresh
// asked.
const bmcEventsDue = "(? > 0 AND (e.last_events IS NULL OR e.refresh_requested IS NOT NULL OR e.last_events < ? - INTERVAL ? SECOND))"

// BMCTasks returns the BMC a poller has to read now and what of them: the
// inventory (see bmcInventoryDue), the health of the components (see
// bmcHealthDue) and the logs of events (see bmcEventsDue). An interval 0
// disables the health or the events.
func (oDb *DB) BMCTasks(ctx context.Context, pollerID int64, interval, healthInterval, eventsInterval time.Duration) ([]BMCTask, error) {
	now, err := oDb.databaseNow(ctx)
	if err != nil {
		return nil, err
	}
	is, hs, es := int64(interval/time.Second), int64(healthInterval/time.Second), int64(eventsInterval/time.Second)
	inventoryArgs := []any{now, is, hs, now, hs}
	healthArgs := []any{hs, now, hs}
	eventsArgs := []any{es, now, es}
	args := append(append(append([]any{pollerID}, inventoryArgs...), healthArgs...), eventsArgs...)
	l, err := oDb.bmcEndpoints(ctx, "WHERE e.poller_id = ? AND ("+bmcInventoryDue+" OR "+bmcHealthDue+" OR "+bmcEventsDue+")"+
		" ORDER BY e.refresh_requested IS NULL, e.last_collect", args...)
	if err != nil {
		return nil, err
	}
	tasks := make([]BMCTask, len(l))
	for i, e := range l {
		t := BMCTask{BMCEndpoint: e}
		failed := e.State == BMCStateUnreachable || e.State == BMCStateAuthFailed || e.State == BMCStateError
		t.Inventory = e.LastCollect == nil || e.RefreshRequested != nil || e.LastCollect.Before(now.Add(-interval)) ||
			(failed && hs > 0 && e.LastCollect.Before(now.Add(-healthInterval)))
		t.Health = hs > 0 && (e.LastHealth == nil || e.RefreshRequested != nil || e.LastHealth.Before(now.Add(-healthInterval)))
		t.Events = es > 0 && (e.LastEvents == nil || e.RefreshRequested != nil || e.LastEvents.Before(now.Add(-eventsInterval)))
		tasks[i] = t
	}
	return tasks, nil
}

// BMCEndpointInput is what an operator sets of a BMC.
type BMCEndpointInput struct {
	Address      string
	NodeID       string
	CredentialID *int64
	PollerID     *int64
	Insecure     bool
}

// InsertBMCEndpoint creates a BMC and returns its id.
func (oDb *DB) InsertBMCEndpoint(ctx context.Context, in BMCEndpointInput, by string) (int64, error) {
	r, err := oDb.ExecContext(ctx, "INSERT INTO bmc_endpoints (address, node_id, credential_id, poller_id, insecure, created_by, created, updated)"+
		" VALUES (?, ?, ?, ?, ?, ?, NOW(), NOW())", in.Address, nullString(in.NodeID), in.CredentialID, in.PollerID, in.Insecure, by)
	if isDuplicate(err) {
		return 0, ErrBMCDuplicate
	} else if err != nil {
		return 0, fmt.Errorf("InsertBMCEndpoint: %w", err)
	}
	oDb.SetChange("bmc_endpoints")
	return r.LastInsertId()
}

// UpdateBMCEndpoint changes a BMC. A change of node starts the approval of
// the first changes again, the BMC new, its error cleared.
func (oDb *DB) UpdateBMCEndpoint(ctx context.Context, id int64, in BMCEndpointInput) error {
	_, err := oDb.ExecContext(ctx, "UPDATE bmc_endpoints SET approved = IF(COALESCE(node_id, '') = ?, approved, 0),"+
		" state = IF(COALESCE(node_id, '') = ?, state, 'new'),"+
		" last_error = IF(COALESCE(node_id, '') = ?, last_error, NULL),"+
		" address = ?, node_id = ?, credential_id = ?, poller_id = ?, insecure = ?, updated = NOW() WHERE id = ?",
		in.NodeID, in.NodeID, in.NodeID, in.Address, nullString(in.NodeID), in.CredentialID, in.PollerID, in.Insecure, id)
	if isDuplicate(err) {
		return ErrBMCDuplicate
	} else if err != nil {
		return fmt.Errorf("UpdateBMCEndpoint: %w", err)
	}
	oDb.SetChange("bmc_endpoints")
	return nil
}

// DeleteBMCEndpoint deletes a BMC, its inventory, its health and its events.
func (oDb *DB) DeleteBMCEndpoint(ctx context.Context, id int64) (bool, error) {
	if _, err := oDb.ExecContext(ctx, "DELETE FROM node_bmc WHERE endpoint_id = ?", id); err != nil {
		return false, fmt.Errorf("DeleteBMCEndpoint: %w", err)
	}
	if _, err := oDb.ExecContext(ctx, "DELETE FROM bmc_health WHERE endpoint_id = ?", id); err != nil {
		return false, fmt.Errorf("DeleteBMCEndpoint: %w", err)
	}
	if _, err := oDb.ExecContext(ctx, "DELETE FROM bmc_events WHERE endpoint_id = ?", id); err != nil {
		return false, fmt.Errorf("DeleteBMCEndpoint: %w", err)
	}
	n, err := oDb.execCountContext(ctx, "DELETE FROM bmc_endpoints WHERE id = ?", id)
	if err != nil {
		return false, fmt.Errorf("DeleteBMCEndpoint: %w", err)
	}
	oDb.SetChange("bmc_endpoints")
	return n > 0, nil
}

// RequestBMCRefresh asks the poller of the BMC to read it at its next poll.
func (oDb *DB) RequestBMCRefresh(ctx context.Context, id int64) error {
	if _, err := oDb.ExecContext(ctx, "UPDATE bmc_endpoints SET refresh_requested = NOW() WHERE id = ?", id); err != nil {
		return fmt.Errorf("RequestBMCRefresh: %w", err)
	}
	oDb.SetChange("bmc_endpoints")
	return nil
}

// SetBMCResult records the outcome of a collect: the state, its error, the
// node found, whether its changes are approved.
func (oDb *DB) SetBMCResult(ctx context.Context, id int64, state, lastError, nodeID string, approved bool) error {
	if _, err := oDb.ExecContext(ctx, "UPDATE bmc_endpoints SET state = ?, last_error = ?, node_id = COALESCE(?, node_id),"+
		" approved = ?, last_collect = NOW(), refresh_requested = NULL WHERE id = ?",
		state, nullString(lastError), nullString(nodeID), approved, id); err != nil {
		return fmt.Errorf("SetBMCResult: %w", err)
	}
	oDb.SetChange("bmc_endpoints")
	return nil
}

// SetBMCApproved records the first changes of the BMC applied.
func (oDb *DB) SetBMCApproved(ctx context.Context, id int64, state string) error {
	if _, err := oDb.ExecContext(ctx, "UPDATE bmc_endpoints SET approved = 1, state = ? WHERE id = ?", state, id); err != nil {
		return fmt.Errorf("SetBMCApproved: %w", err)
	}
	oDb.SetChange("bmc_endpoints")
	return nil
}

// --- inventories

// SetBMCInventory records the last inventory of a BMC.
func (oDb *DB) SetBMCInventory(ctx context.Context, endpointID int64, nodeID, inventory string) error {
	if _, err := oDb.ExecContext(ctx, "INSERT INTO node_bmc (endpoint_id, node_id, inventory, collected) VALUES (?, ?, ?, NOW())"+
		" ON DUPLICATE KEY UPDATE node_id = VALUES(node_id), inventory = VALUES(inventory), collected = VALUES(collected)",
		endpointID, nullString(nodeID), inventory); err != nil {
		return fmt.Errorf("SetBMCInventory: %w", err)
	}
	oDb.SetChange("node_bmc")
	return nil
}

// --- health

// SetBMCHealth records the health of the components of a BMC, components the
// JSON of their list, rollup the worst of them: the list is rewritten only
// when it changed.
func (oDb *DB) SetBMCHealth(ctx context.Context, endpointID int64, rollup, components string) error {
	sum := md5.Sum([]byte(components))
	digest := hex.EncodeToString(sum[:])
	n, err := oDb.execCountContext(ctx, "INSERT INTO bmc_health (endpoint_id, components, digest, changed) VALUES (?, ?, ?, NOW())"+
		" ON DUPLICATE KEY UPDATE changed = IF(digest = VALUES(digest), changed, VALUES(changed)),"+
		" components = IF(digest = VALUES(digest), components, VALUES(components)), digest = VALUES(digest)",
		endpointID, components, digest)
	if err != nil {
		return fmt.Errorf("SetBMCHealth: %w", err)
	}
	if n > 0 {
		oDb.SetChange("bmc_health")
	}
	if n, err = oDb.execCountContext(ctx, "UPDATE bmc_endpoints SET health = ? WHERE id = ? AND health <> ?", rollup, endpointID, rollup); err != nil {
		return fmt.Errorf("SetBMCHealth: %w", err)
	} else if n > 0 {
		oDb.SetChange("bmc_endpoints")
	}
	if _, err := oDb.ExecContext(ctx, "UPDATE bmc_endpoints SET last_health = NOW() WHERE id = ?", endpointID); err != nil {
		return fmt.Errorf("SetBMCHealth: %w", err)
	}
	return nil
}

// BMCHealthOf returns the last health of the components of a BMC, nil when
// none.
func (oDb *DB) BMCHealthOf(ctx context.Context, endpointID int64) (*BMCHealth, error) {
	var h BMCHealth
	err := oDb.DB.QueryRowContext(ctx, "SELECT endpoint_id, components, changed FROM bmc_health WHERE endpoint_id = ?", endpointID).
		Scan(&h.EndpointID, &h.Components, &h.Changed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("BMCHealthOf: %w", err)
	}
	return &h, nil
}

// BMCInventoryOf returns the last inventory of a BMC, nil when none.
func (oDb *DB) BMCInventoryOf(ctx context.Context, endpointID int64) (*BMCInventory, error) {
	var (
		inv  BMCInventory
		node sql.NullString
	)
	err := oDb.DB.QueryRowContext(ctx, "SELECT endpoint_id, node_id, inventory, collected FROM node_bmc WHERE endpoint_id = ?", endpointID).
		Scan(&inv.EndpointID, &node, &inv.Inventory, &inv.Collected)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("BMCInventoryOf: %w", err)
	}
	inv.NodeID = node.String
	return &inv, nil
}

// --- rules

// BMCFieldRules returns the rules set for the properties, by property.
func (oDb *DB) BMCFieldRules(ctx context.Context) (map[string]string, error) {
	rows, err := oDb.DB.QueryContext(ctx, "SELECT field, rule FROM bmc_field_rules")
	if err != nil {
		return nil, fmt.Errorf("BMCFieldRules: %w", err)
	}
	defer func() { _ = rows.Close() }()
	m := map[string]string{}
	for rows.Next() {
		var f, r string
		if err := rows.Scan(&f, &r); err != nil {
			return nil, fmt.Errorf("BMCFieldRules: %w", err)
		}
		m[f] = r
	}
	return m, rows.Err()
}

// SetBMCFieldRules replaces the rules set: a property absent has its default
// rule.
func (oDb *DB) SetBMCFieldRules(ctx context.Context, rules map[string]string, by string) error {
	if _, err := oDb.ExecContext(ctx, "DELETE FROM bmc_field_rules"); err != nil {
		return fmt.Errorf("SetBMCFieldRules: %w", err)
	}
	for f, r := range rules {
		if _, err := oDb.ExecContext(ctx, "INSERT INTO bmc_field_rules (field, rule, updated_by, updated) VALUES (?, ?, ?, NOW())", f, r, by); err != nil {
			return fmt.Errorf("SetBMCFieldRules: %w", err)
		}
	}
	oDb.SetChange("bmc_field_rules")
	return nil
}

// --- nodes

// NodePropsMap returns the properties of a node, those given, as the API
// gives them, nil for an unknown node.
func (oDb *DB) NodePropsMap(ctx context.Context, nodeID string, props []string) (map[string]any, error) {
	cols := make([]string, len(props))
	for i, p := range props {
		cols[i] = "`" + strings.ReplaceAll(p, "`", "") + "`"
	}
	rows, err := oDb.DB.QueryContext(ctx, "SELECT "+strings.Join(cols, ", ")+" FROM nodes WHERE node_id = ?", nodeID)
	if err != nil {
		return nil, fmt.Errorf("NodePropsMap: %w", err)
	}
	defer func() { _ = rows.Close() }()
	if !rows.Next() {
		return nil, rows.Err()
	}
	values := make([]any, len(props))
	ptrs := make([]any, len(props))
	for i := range values {
		ptrs[i] = &values[i]
	}
	if err := rows.Scan(ptrs...); err != nil {
		return nil, fmt.Errorf("NodePropsMap: %w", err)
	}
	m := make(map[string]any, len(props))
	for i, p := range props {
		switch v := values[i].(type) {
		case []byte:
			m[p] = string(v)
		case int64:
			m[p] = float64(v)
		default:
			m[p] = v
		}
	}
	return m, nil
}

// BMCCandidate is a node bearing a serial of a BMC.
type BMCCandidate struct {
	NodeID   string
	Nodename string
	App      string
	Serial   string
	Model    string
}

// BMCCandidates returns the nodes bearing one of the serials, by name.
func (oDb *DB) BMCCandidates(ctx context.Context, serials []string) ([]BMCCandidate, error) {
	l := []BMCCandidate{}
	var args []any
	for _, s := range serials {
		if s = strings.TrimSpace(s); s != "" {
			args = append(args, s)
		}
	}
	if len(args) == 0 {
		return l, nil
	}
	rows, err := oDb.DB.QueryContext(ctx, "SELECT node_id, COALESCE(nodename, ''), COALESCE(app, ''), COALESCE(serial, ''), COALESCE(model, '')"+
		" FROM nodes WHERE serial IN (?"+strings.Repeat(", ?", len(args)-1)+") ORDER BY nodename, node_id", args...)
	if err != nil {
		return nil, fmt.Errorf("BMCCandidates: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var n BMCCandidate
		if err := rows.Scan(&n.NodeID, &n.Nodename, &n.App, &n.Serial, &n.Model); err != nil {
			return nil, fmt.Errorf("BMCCandidates: %w", err)
		}
		l = append(l, n)
	}
	return l, rows.Err()
}

// NodeIDsWhere returns the ids of the nodes whose column equals value, at
// most two: the caller wants one.
func (oDb *DB) NodeIDsWhere(ctx context.Context, column, value string) ([]string, error) {
	switch column {
	case "serial", "nodename":
	default:
		return nil, fmt.Errorf("NodeIDsWhere: unexpected column %s", column)
	}
	rows, err := oDb.DB.QueryContext(ctx, "SELECT node_id FROM nodes WHERE "+column+" = ? AND "+column+" != '' LIMIT 2", value)
	if err != nil {
		return nil, fmt.Errorf("NodeIDsWhere: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var l []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		l = append(l, id)
	}
	return l, rows.Err()
}

// SetNodeFieldSources records who wrote the properties of a node.
func (oDb *DB) SetNodeFieldSources(ctx context.Context, nodeID, source, detail string, fields []string) error {
	if len(fields) == 0 {
		return nil
	}
	values := make([]string, len(fields))
	args := make([]any, 0, len(fields)*4)
	for i, f := range fields {
		values[i] = "(?, ?, ?, ?, NOW())"
		args = append(args, nodeID, f, source, detail)
	}
	if _, err := oDb.ExecContext(ctx, "INSERT INTO node_field_sources (node_id, field, source, detail, updated) VALUES "+
		strings.Join(values, ", ")+
		" ON DUPLICATE KEY UPDATE source = VALUES(source), detail = VALUES(detail), updated = VALUES(updated)", args...); err != nil {
		return fmt.Errorf("SetNodeFieldSources: %w", err)
	}
	return nil
}

// NodeFieldSources returns who wrote the properties of a node, by property.
func (oDb *DB) NodeFieldSources(ctx context.Context, nodeID string) ([]NodeFieldSource, error) {
	rows, err := oDb.DB.QueryContext(ctx, "SELECT field, source, detail, updated FROM node_field_sources WHERE node_id = ? ORDER BY field", nodeID)
	if err != nil {
		return nil, fmt.Errorf("NodeFieldSources: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var l []NodeFieldSource
	for rows.Next() {
		var s NodeFieldSource
		if err := rows.Scan(&s.Field, &s.Source, &s.Detail, &s.Updated); err != nil {
			return nil, err
		}
		l = append(l, s)
	}
	return l, rows.Err()
}

// UserExists returns whether the user id exists.
func (oDb *DB) UserExists(ctx context.Context, id int64) (bool, error) {
	var n int
	if err := oDb.DB.QueryRowContext(ctx, "SELECT COUNT(*) FROM auth_user WHERE id = ?", id).Scan(&n); err != nil {
		return false, fmt.Errorf("UserExists: %w", err)
	}
	return n > 0, nil
}

// bmcEndpointsListTable is the BMC as listed (GET /bmc/endpoints), with the
// name and app of their node, the names of their credentials and poller: a
// derived table under the name of the table, its computed columns sorted
// and filtered as the others.
const bmcEndpointsListTable = `(SELECT e.id, e.address, COALESCE(e.node_id, '') AS node_id,
	COALESCE(n.nodename, '') AS nodename, COALESCE(n.app, '') AS app,
	e.credential_id, COALESCE(c.name, '') AS credential_name, e.poller_id, COALESCE(p.name, '') AS poller_name,
	e.insecure, e.state, COALESCE(e.last_error, '') AS last_error, e.last_collect, e.refresh_requested,
	e.approved, e.health, e.last_health, e.created_by, e.created, e.updated
	FROM bmc_endpoints e
	LEFT JOIN nodes n ON n.node_id = e.node_id
	LEFT JOIN bmc_credentials c ON c.id = e.credential_id
	LEFT JOIN bmc_pollers p ON p.id = e.poller_id) AS bmc_endpoints`

// GetBMCEndpointsList returns the BMC the caller sees, by address unless
// sorted otherwise: all for a Manager; for the others, those of the nodes of
// the apps their groups are responsible for, and those of no node they
// declared, user their email.
func (oDb *DB) GetBMCEndpointsList(ctx context.Context, p ListParams, user string) ([]map[string]any, error) {
	var (
		conds []string
		args  []any
	)
	if !p.IsManager {
		groups := cleanGroups(p.Groups)
		mine := "(bmc_endpoints.node_id = '' AND bmc_endpoints.created_by = ? AND ? <> '')"
		if len(groups) == 0 {
			conds = append(conds, mine)
			args = append(args, user, user)
		} else {
			conds = append(conds, "(bmc_endpoints.app IN (SELECT a.app FROM apps a"+
				" JOIN apps_responsibles ar ON ar.app_id = a.id JOIN auth_group ag ON ag.id = ar.group_id"+
				" WHERE ag.role IN ("+Placeholders(len(groups))+")) OR "+mine+")")
			for _, g := range groups {
				args = append(args, g)
			}
			args = append(args, user, user)
		}
	}
	return oDb.listQuery(ctx, "GetBMCEndpointsList", bmcEndpointsListTable, conds, args, "bmc_endpoints.address", p)
}
