package feederhandlers

import (
	"github.com/labstack/echo/v4"

	"github.com/opensvc/oc3/cdb"
	"github.com/opensvc/oc3/feeder"
	"github.com/opensvc/oc3/util/logkey"
)

func (a *Api) GetNodeActionQueued(c echo.Context) error {
	nodeID, log := getNodeIDAndLogger(c, "GetNodeActionQueued")
	if nodeID == "" {
		return JSONNodeAuthProblem(c)
	}
	ctx := c.Request().Context()
	// Read and marked sent at once: an action handed out here is not
	// cancelled meanwhile, and one past its deadline is not handed out.
	l, err := a.ODB.ActionQTakeForNodeID(ctx, nodeID, cdb.ActionQTypeFeed)
	if err != nil {
		log.Error("get node action queued", logkey.Error, err)
		return JSONError(c)
	}

	actions := make([]feeder.QueuedAction, len(l))
	for i, a := range l {
		actions[i] = feeder.QueuedAction{
			Command:    a.Command,
			DequeuedAt: a.DateDequeued,
			QueuedAt:   a.DateQueued,
			Id:         a.ID,
			SvcId:      a.SvcId,
			Svcname:    a.Svcname,
			Nodename:   a.Nodename,
			Status:     a.Status,
		}
	}
	if len(l) > 0 {
		a.notifyChanges(c)
	}
	return c.JSON(200, feeder.QueuedActions{Actions: actions})
}
