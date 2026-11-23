package serverhandlers

import (
	"context"
	"net/http"

	"github.com/labstack/echo/v4"

	"github.com/opensvc/oc3/cdb"
	"github.com/opensvc/oc3/server"
	"github.com/opensvc/oc3/util/echolog"
	"github.com/opensvc/oc3/util/logkey"
)

// GetServiceActions handles GET /services/{svc_id}/actions: the actions the
// agents ran on the service, as the historical collector's service actions tab
// (table_actions_svc). A service unknown or out of the caller's reach is a 404,
// before any list.
func (a *Api) GetServiceActions(c echo.Context, svcId string, params server.GetServiceActionsParams) error {
	log := echolog.GetLogHandler(c, "GetServiceActions")
	var svc *cdb.DBService
	if IsAuthByNode(c) {
		// a node reads the actions of the services it hosts
		s, err := a.callerService(c, c.Request().Context(), svcId)
		if err != nil {
			log.Error("cannot resolve service", "svc_id", svcId, logkey.Error, err)
			return JSONProblemf(c, http.StatusInternalServerError, "cannot resolve service %s", svcId)
		}
		if s == nil {
			return JSONProblemf(c, http.StatusNotFound, "service %s not found", svcId)
		}
		svc = s
	} else {
		s, err := a.resolveServiceRow(c, log, c.Request().Context(), svcId)
		if err != nil {
			return err
		}
		if err := a.resolveService(c, log, s.SvcID); err != nil {
			return err
		}
		svc = s
	}
	return a.handleList(c, "GetServiceActions", "service_action", listEndpointParams{
		props: params.Props, limit: params.Limit, offset: params.Offset,
		meta: params.Meta, stats: params.Stats, orderby: params.Orderby, groupby: params.Groupby,
		filter: params.Filter,
	}, func(ctx context.Context, p cdb.ListParams) ([]map[string]any, error) {
		return a.ODB.GetServiceActions(ctx, svc.SvcID, p)
	})
}
