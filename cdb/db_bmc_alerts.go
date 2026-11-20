package cdb

import (
	"context"
	"fmt"
	"time"
)

// The alerts of the BMC, on the node of each: the outcome of its last
// collect, or a collect late.
const (
	AlertBMCUnreachable   = "bmc unreachable"
	AlertBMCAuthFailed    = "bmc credentials refused"
	AlertBMCError         = "bmc error"
	AlertBMCMismatch      = "bmc serial mismatch"
	AlertBMCPending       = "bmc changes pending"
	AlertBMCNotCollected  = "bmc not collected"
	bmcAlertTypesSQLQuote = `"` + AlertBMCUnreachable + `", "` + AlertBMCAuthFailed + `", "` + AlertBMCError + `", "` +
		AlertBMCMismatch + `", "` + AlertBMCPending + `", "` + AlertBMCNotCollected + `"`
)

// DashboardUpdateBMC raises the alerts of the BMC of the nodes and removes
// those whose cause is gone: unreachable, credentials refused, error, serial
// mismatch and changes pending as the last collect said, and not collected
// for twice the interval (no poller, a poller down) when the last collect
// gave none of these. A BMC without node has none: the BMC page lists it.
func (oDb *DB) DashboardUpdateBMC(ctx context.Context, interval time.Duration) error {
	now, err := oDb.databaseNow(ctx)
	if err != nil {
		return err
	}
	late := now.Add(-2 * interval)
	u := alertsUpsert{
		source: `SELECT dash_type, "" AS svc_id, dash_severity, dash_fmt, dash_dict, dash_created,
		  MD5(dash_dict) AS dash_dict_md5, dash_env, ? AS dash_updated, node_id, dash_instance
		FROM (SELECT
		  CASE
		    WHEN e.state = 'unreachable' THEN "` + AlertBMCUnreachable + `"
		    WHEN e.state = 'auth_failed' THEN "` + AlertBMCAuthFailed + `"
		    WHEN e.state = 'error' THEN "` + AlertBMCError + `"
		    WHEN e.state = 'mismatch' THEN "` + AlertBMCMismatch + `"
		    WHEN COALESCE(e.last_collect, e.created) < ? THEN "` + AlertBMCNotCollected + `"
		    WHEN e.state = 'pending' THEN "` + AlertBMCPending + `"
		  END AS dash_type,
		  CASE
		    WHEN e.state IN ('auth_failed', 'mismatch') THEN 2
		    WHEN e.state = 'pending' AND COALESCE(e.last_collect, e.created) >= ? THEN 0
		    ELSE 1
		  END AS dash_severity,
		  CASE
		    WHEN e.state = 'unreachable' THEN "the BMC %(address)s is unreachable: %(error)s"
		    WHEN e.state = 'auth_failed' THEN "the BMC %(address)s refuses its credentials %(credential)s"
		    WHEN e.state = 'error' THEN "the BMC %(address)s fails: %(error)s"
		    WHEN e.state = 'mismatch' THEN "the BMC %(address)s is the controller of another server: %(error)s"
		    WHEN COALESCE(e.last_collect, e.created) < ? THEN "the BMC %(address)s is not collected since %(since)s, by the poller %(poller)s"
		    ELSE "the changes the BMC %(address)s makes to the node wait for an approval"
		  END AS dash_fmt,
		  JSON_OBJECT('address', e.address, 'error', LEFT(COALESCE(e.last_error, ''), 200),
		    'credential', COALESCE(c.name, ''), 'poller', COALESCE(p.name, ''),
		    'since', COALESCE(DATE_FORMAT(e.last_collect, '%Y-%m-%d %H:%i'), 'its creation')) AS dash_dict,
		  COALESCE(e.last_collect, e.created) AS dash_created,
		  n.node_env AS dash_env,
		  e.node_id,
		  e.address AS dash_instance
		FROM bmc_endpoints e
		JOIN nodes n ON n.node_id = e.node_id
		LEFT JOIN bmc_credentials c ON c.id = e.credential_id
		LEFT JOIN bmc_pollers p ON p.id = e.poller_id) a
		WHERE dash_type IS NOT NULL`,
		args:    []any{now, late, late, late},
		columns: positionalAlertColumns,
		update: []string{"dash_updated = s.dash_updated", "dash_severity = s.dash_severity", "dash_fmt = s.dash_fmt",
			"dash_dict = s.dash_dict", "dash_dict_md5 = s.dash_dict_md5"},
	}
	if count, err := oDb.upsertAlerts(ctx, u); err != nil {
		return fmt.Errorf("DashboardUpdateBMC: %w", err)
	} else if count > 0 {
		oDb.SetChange("dashboard")
	}
	request := `DELETE FROM dashboard WHERE dash_type IN (` + bmcAlertTypesSQLQuote + `) AND (dash_updated < ? OR dash_updated IS NULL)`
	if count, err := oDb.execCountContext(ctx, request, now); err != nil {
		return fmt.Errorf("DashboardUpdateBMC: %w", err)
	} else if count > 0 {
		oDb.SetChange("dashboard")
	}
	return nil
}

// DashboardDeleteBMC removes the alerts of the BMC, the integration disabled.
func (oDb *DB) DashboardDeleteBMC(ctx context.Context) error {
	request := `DELETE FROM dashboard WHERE dash_type IN (` + bmcAlertTypesSQLQuote + `)`
	if count, err := oDb.execCountContext(ctx, request); err != nil {
		return fmt.Errorf("DashboardDeleteBMC: %w", err)
	} else if count > 0 {
		oDb.SetChange("dashboard")
	}
	return nil
}
