package cdb

import (
	"context"
	"fmt"
)

// nodeHostsServiceCond is the condition of the services a node hosts, the
// alias s their services row: an instance on the node, or an instance in a
// container the node is (mon_vmname), as the collector v2 agent api allowed.
const nodeHostsServiceCond = "EXISTS (SELECT 1 FROM svcmon m WHERE m.svc_id = s.svc_id AND (m.node_id = ? OR (m.mon_vmname = ? AND ? <> '')))"

// NodeHostedServiceSQL is the subquery of the ids of the services a node hosts,
// its arguments the node id and the node name twice: for the list filters of a
// node caller.
const NodeHostedServiceSQL = "SELECT m.svc_id FROM svcmon m WHERE m.node_id = ? OR (m.mon_vmname = ? AND ? <> '')"

// ServiceHostedByNode returns the service of an id or a name a node hosts,
// nil when it hosts none: a name is looked for among the services of the node
// only, as the agent names its own services.
func (oDb *DB) ServiceHostedByNode(ctx context.Context, nodeID, nodename, key string) (*DBService, error) {
	query := `SELECT s.svc_id, s.svcname, COALESCE(s.svc_app, '') FROM services s WHERE `
	if isServiceID(key) {
		query += "s.svc_id = ?"
	} else {
		query += "s.svcname = ?"
	}
	query += " AND " + nodeHostsServiceCond + " LIMIT 2"
	services, err := oDb.queryDBServices(ctx, query, key, nodeID, nodename, nodename)
	switch {
	case err != nil:
		return nil, fmt.Errorf("ServiceHostedByNode: %w", err)
	case len(services) == 0:
		return nil, nil
	case len(services) > 1:
		return nil, AmbiguousServiceError{Name: key}
	}
	return &services[0], nil
}
