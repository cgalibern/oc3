package serverhandlers

import (
	"context"

	"github.com/labstack/echo/v4"

	"github.com/opensvc/oc3/cdb"
	"github.com/opensvc/oc3/schema"
)

// The scope of a node caller. A node authenticated sees itself and the
// services it hosts, as the collector v2 agent api allowed: its alerts,
// checks, disks, logs, actions and those of its services. A handler grants it
// once it checked the object is the node's (grantNodeScope): the list then
// runs as a Manager's, on that object only, with the filters of the scope
// added. Nothing else changes for a node: without the grant, its lists hold
// what a user of no group sees, nothing.

// xNodeScope is the context key of the scope granted.
const xNodeScope = "XNodeScope"

type nodeScope struct {
	filters []cdb.ColumnFilter
}

// grantNodeScope lets the lists of the request run unrestricted but for
// filters, the handler having checked that a node caller may see the object
// they are of. A no-op for the other callers.
func grantNodeScope(c echo.Context, filters ...cdb.ColumnFilter) {
	if !IsAuthByNode(c) {
		return
	}
	c.Set(xNodeScope, &nodeScope{filters: filters})
}

// callerListScope returns the access control of a list for the caller: its
// groups and whether it is a Manager, or, for a node granted its scope, no
// group, as a Manager, and the filters of the scope.
func callerListScope(c echo.Context) ([]string, bool, []cdb.ColumnFilter) {
	if s, ok := c.Get(xNodeScope).(*nodeScope); ok && IsAuthByNode(c) {
		return nil, true, s.filters
	}
	return UserGroupsFromContext(c), IsManager(c), nil
}

// callerService resolves a service by id or name for the caller, nil when
// unknown or not visible. A node caller resolves only the services it hosts,
// and is granted its scope on it; a user resolves it as before, its lists
// filtered by its groups.
func (a *Api) callerService(c echo.Context, ctx context.Context, svcID string) (*cdb.DBService, error) {
	if nodeID, nodename, _ := callerNode(c); nodeID != "" {
		svc, err := a.ODB.ServiceHostedByNode(ctx, nodeID, nodename, svcID)
		if err == nil && svc != nil {
			grantNodeScope(c)
		}
		return svc, err
	}
	return a.ODB.ServiceBySvcIDOrName(ctx, svcID, UserGroupsFromContext(c), IsManager(c))
}

// nodeHostedFilter is the filter of the rows of a node caller: those of the
// node, or of a service it hosts, nodeCol and svcCol the node id and the
// service id columns of the list, the query joining the table of nodeCol.
func nodeHostedFilter(nodeCol, svcCol *schema.Col, nodeID, nodename string) cdb.ColumnFilter {
	return cdb.ColumnFilter{
		Col:  nodeCol,
		Expr: "(" + nodeCol.Qualified() + " = ? OR " + svcCol.Qualified() + " IN (" + cdb.NodeHostedServiceSQL + "))",
		Args: []any{nodeID, nodeID, nodename, nodename},
	}
}

// callerActor names the caller in the records of its changes: the user
// email, or root@<nodename> for a node, as the collector v2 named the agent.
func callerActor(c echo.Context) string {
	if _, nodename, _ := callerNode(c); nodename != "" {
		return "root@" + nodename
	}
	email, _ := c.Get(XUserEmail).(string)
	return email
}
