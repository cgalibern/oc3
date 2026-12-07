package serverhandlers

import (
	"context"

	"github.com/labstack/echo/v4"

	"github.com/opensvc/oc3/cdb"
	"github.com/opensvc/oc3/server"
	"github.com/opensvc/oc3/util/echolog"
)

// GetNode handles GET /nodes/{node_id}
func (a *Api) GetNode(c echo.Context, nodeId string, params server.GetNodeParams) error {
	// A node reads itself only.
	if IsAuthByNode(c) {
		log := echolog.GetLogHandler(c, "GetNode")
		node, err := a.resolveNode(c, log, nodeId)
		if err != nil {
			return err
		}
		if err := a.requireNodeVisible(c, log, node); err != nil {
			return err
		}
		nodeId = node.NodeID
	}
	return a.handleItem(c, "GetNode", "node", "node_id", nodeId, listEndpointParams{
		props: params.Props, limit: params.Limit, offset: params.Offset,
		meta: params.Meta, stats: params.Stats, orderby: params.Orderby, groupby: params.Groupby,
	}, func(ctx context.Context, p cdb.ListParams) ([]map[string]any, error) {
		return a.ODB.GetNode(ctx, nodeId, p)
	})
}
