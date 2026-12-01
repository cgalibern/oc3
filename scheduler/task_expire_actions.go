package scheduler

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/opensvc/oc3/cdb"
)

// TaskExpireActions cancels the queued actions their agent did not take
// before their deadline: the reboots and the shutdowns of the nodes, queued
// with one (server.actions.power_timeout). It only records what the handing
// out of the actions enforces already, an action past its deadline being
// never handed out: see cdb.ExpireActions.
var TaskExpireActions = Task{
	name:    "expire_actions",
	desc:    "cancel the queued actions their agent did not take before their deadline (the reboots and shutdowns of the nodes)",
	period:  time.Minute,
	fn:      taskExpireActions,
	timeout: time.Minute,
}

func taskExpireActions(ctx context.Context, task *Task) error {
	odb := task.DB()
	l, err := odb.ExpireActions(ctx)
	if err != nil || len(l) == 0 {
		return err
	}
	var errs []error
	for _, a := range l {
		task.Infof("action %d cancelled, not taken by the agent of node %s before its deadline: %s", a.ID, a.NodeID, a.Command)
		entry := cdb.LogEntry{
			Action: "action_queue.update",
			User:   "scheduler",
			Fmt:    "action %(id)d cancelled, not taken by the agent before its deadline: %(command)s",
			Dict:   map[string]any{"id": a.ID, "command": a.Command},
			Level:  "warning",
		}
		if id, err := uuid.Parse(a.NodeID); err == nil {
			entry.NodeID = &id
		}
		if id, err := uuid.Parse(a.SvcID); err == nil {
			entry.SvcID = &id
		}
		if err := odb.Log(ctx, entry); err != nil {
			errs = append(errs, err)
		}
	}
	if err := odb.Session.NotifyChanges(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
