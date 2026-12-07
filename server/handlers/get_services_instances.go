package serverhandlers

import (
	"context"

	"github.com/labstack/echo/v4"

	"github.com/opensvc/oc3/cdb"
	"github.com/opensvc/oc3/schema"
	"github.com/opensvc/oc3/server"
)

// GetServicesInstances handles GET /services_instances
func (a *Api) GetServicesInstances(c echo.Context, params server.GetServicesInstancesParams) error {
	odb := a.ODB
	// A node lists the instances of the services it hosts, on all their
	// nodes, as om svc collector status did.
	if nodeID, nodename, _ := callerNode(c); nodeID != "" {
		grantNodeScope(c, nodeHostedFilter(schema.SvcmonNodeID, schema.SvcmonSvcID, nodeID, nodename))
	}
	return a.handleList(c, "GetServicesInstances", "instance", listEndpointParams{
		props: params.Props, limit: params.Limit, offset: params.Offset,
		meta: params.Meta, stats: params.Stats, orderby: params.Orderby, groupby: params.Groupby,
		filter: params.Filter,
	}, func(ctx context.Context, p cdb.ListParams) ([]map[string]any, error) {
		return odb.GetServicesInstances(ctx, p)
	})
}
