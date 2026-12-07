package cdb

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

type (
	// BMCDiscovery is a range of addresses a poller probes for BMC, with the
	// settings of the BMC it declares.
	BMCDiscovery struct {
		ID             int64
		Addresses      string
		Scheme         string
		Port           int
		PollerID       *int64
		PollerName     string
		CredentialID   *int64
		CredentialName string
		Insecure       bool
		// Every is the interval between two runs, 0 for a run on request
		// only.
		Every        time.Duration
		RunRequested *time.Time
		LastRun      *time.Time
		LastError    string
		Probed       int
		Found        int
		Declared     int
		CreatedBy    string
		Created      time.Time
		Updated      time.Time
	}

	// BMCDiscoveryInput is what a Manager sets of a discovery.
	BMCDiscoveryInput struct {
		Addresses    string
		Scheme       string
		Port         int
		PollerID     *int64
		CredentialID *int64
		Insecure     bool
		Every        time.Duration
	}
)

const bmcDiscoverySelect = "SELECT d.id, d.addresses, d.scheme, d.port, d.poller_id, COALESCE(p.name, ''), d.credential_id, COALESCE(c.name, '')," +
	" d.insecure, d.every_s, d.run_requested, d.last_run, COALESCE(d.last_error, ''), d.probed, d.found, d.declared," +
	" d.created_by, d.created, d.updated" +
	" FROM bmc_discoveries d" +
	" LEFT JOIN bmc_pollers p ON p.id = d.poller_id" +
	" LEFT JOIN bmc_credentials c ON c.id = d.credential_id"

func (oDb *DB) bmcDiscoveries(ctx context.Context, where string, args ...any) ([]BMCDiscovery, error) {
	rows, err := oDb.DB.QueryContext(ctx, bmcDiscoverySelect+" "+where, args...)
	if err != nil {
		return nil, fmt.Errorf("bmcDiscoveries: %w", err)
	}
	defer func() { _ = rows.Close() }()
	l := []BMCDiscovery{}
	for rows.Next() {
		var (
			d                BMCDiscovery
			pollerID, credID sql.NullInt64
			runAt, lastRun   sql.NullTime
			everyS           int64
		)
		if err := rows.Scan(&d.ID, &d.Addresses, &d.Scheme, &d.Port, &pollerID, &d.PollerName, &credID, &d.CredentialName,
			&d.Insecure, &everyS, &runAt, &lastRun, &d.LastError, &d.Probed, &d.Found, &d.Declared,
			&d.CreatedBy, &d.Created, &d.Updated); err != nil {
			return nil, fmt.Errorf("bmcDiscoveries: %w", err)
		}
		d.PollerID, d.CredentialID = nullInt(pollerID), nullInt(credID)
		d.RunRequested, d.LastRun = nullTime(runAt), nullTime(lastRun)
		d.Every = time.Duration(everyS) * time.Second
		l = append(l, d)
	}
	return l, rows.Err()
}

// BMCDiscoveries returns the discoveries, by id.
func (oDb *DB) BMCDiscoveries(ctx context.Context) ([]BMCDiscovery, error) {
	return oDb.bmcDiscoveries(ctx, "ORDER BY d.id")
}

// BMCDiscovery returns the discovery id, nil when none.
func (oDb *DB) BMCDiscovery(ctx context.Context, id int64) (*BMCDiscovery, error) {
	l, err := oDb.bmcDiscoveries(ctx, "WHERE d.id = ?", id)
	if err != nil || len(l) == 0 {
		return nil, err
	}
	return &l[0], nil
}

// BMCDiscoveryTasks returns the discoveries a poller has to run now: asked
// for, or recurring and last run more than their interval ago.
func (oDb *DB) BMCDiscoveryTasks(ctx context.Context, pollerID int64) ([]BMCDiscovery, error) {
	return oDb.bmcDiscoveries(ctx, "WHERE d.poller_id = ? AND (d.run_requested IS NOT NULL"+
		" OR (d.every_s > 0 AND (d.last_run IS NULL OR d.last_run < NOW() - INTERVAL d.every_s SECOND))) ORDER BY d.id", pollerID)
}

// InsertBMCDiscovery creates a discovery, to run at once, and returns its id.
func (oDb *DB) InsertBMCDiscovery(ctx context.Context, in BMCDiscoveryInput, by string) (int64, error) {
	r, err := oDb.ExecContext(ctx, "INSERT INTO bmc_discoveries (addresses, scheme, port, poller_id, credential_id, insecure, every_s,"+
		" run_requested, created_by, created, updated) VALUES (?, ?, ?, ?, ?, ?, ?, NOW(), ?, NOW(), NOW())",
		in.Addresses, in.Scheme, in.Port, in.PollerID, in.CredentialID, in.Insecure, int64(in.Every/time.Second), by)
	if err != nil {
		return 0, fmt.Errorf("InsertBMCDiscovery: %w", err)
	}
	oDb.SetChange("bmc_discoveries")
	return r.LastInsertId()
}

// UpdateBMCDiscovery changes a discovery.
func (oDb *DB) UpdateBMCDiscovery(ctx context.Context, id int64, in BMCDiscoveryInput) error {
	if _, err := oDb.ExecContext(ctx, "UPDATE bmc_discoveries SET addresses = ?, scheme = ?, port = ?, poller_id = ?, credential_id = ?,"+
		" insecure = ?, every_s = ?, updated = NOW() WHERE id = ?",
		in.Addresses, in.Scheme, in.Port, in.PollerID, in.CredentialID, in.Insecure, int64(in.Every/time.Second), id); err != nil {
		return fmt.Errorf("UpdateBMCDiscovery: %w", err)
	}
	oDb.SetChange("bmc_discoveries")
	return nil
}

// DeleteBMCDiscovery deletes a discovery, not the BMC it declared.
func (oDb *DB) DeleteBMCDiscovery(ctx context.Context, id int64) (bool, error) {
	n, err := oDb.execCountContext(ctx, "DELETE FROM bmc_discoveries WHERE id = ?", id)
	if err != nil {
		return false, fmt.Errorf("DeleteBMCDiscovery: %w", err)
	}
	oDb.SetChange("bmc_discoveries")
	return n > 0, nil
}

// RequestBMCDiscoveryRun asks the poller of a discovery to run it at its
// next poll.
func (oDb *DB) RequestBMCDiscoveryRun(ctx context.Context, id int64) error {
	if _, err := oDb.ExecContext(ctx, "UPDATE bmc_discoveries SET run_requested = NOW() WHERE id = ?", id); err != nil {
		return fmt.Errorf("RequestBMCDiscoveryRun: %w", err)
	}
	oDb.SetChange("bmc_discoveries")
	return nil
}

// SetBMCDiscoveryResult records the outcome of a run.
func (oDb *DB) SetBMCDiscoveryResult(ctx context.Context, id int64, lastError string, probed, found, declared int) error {
	if _, err := oDb.ExecContext(ctx, "UPDATE bmc_discoveries SET last_run = NOW(), run_requested = NULL, last_error = ?,"+
		" probed = ?, found = ?, declared = ? WHERE id = ?", nullString(lastError), probed, found, declared, id); err != nil {
		return fmt.Errorf("SetBMCDiscoveryResult: %w", err)
	}
	oDb.SetChange("bmc_discoveries")
	return nil
}
