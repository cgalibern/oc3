package scheduler

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/spf13/viper"
)

// TaskTouchInstances moves the dates of the instances and resources, and of
// their current status logs, to the last_comm of their node, once they are
// scheduler.task.touch_instances.max_age behind it (5m by default, 0 disables
// it): svcmon.mon_updated, svcmon_log_last.mon_end, resmon.updated and
// resmon_log_last.res_end, as the ping of the old collector did at each ping.
//
// oc3 does not need it, the latest of a date and of last_comm being what it
// reads (cdb.lastSeen): it is for the readers of the columns themselves, the
// web2py collector or the SQL of a site. Run every minute, each node at its own
// phase, its writes are spread instead of coming all at once at each max_age.
var TaskTouchInstances = Task{
	name:    "touch_instances",
	desc:    "move the dates of the instances and resources to the last_comm of their node, once scheduler.task.touch_instances.max_age (default 5m) behind",
	period:  time.Minute,
	fn:      taskTouchInstances,
	timeout: time.Minute,
}

// touchBatch is how many nodes a statement moves the rows of.
const touchBatch = 200

// touchWithin is how long ago a node must have been heard from for its rows
// to be moved: the rows of the others were moved before it went silent.
const touchWithin = 24 * time.Hour

var touchRows = promauto.NewCounterVec(
	prometheus.CounterOpts{
		Namespace: "oc3",
		Subsystem: "scheduler",
		Name:      "touch_instances_rows_total",
		Help:      "Rows the touch_instances task moved the date of, by table.",
	},
	[]string{"table"},
)

// touchInstancesMaxAge returns the scheduler.task.touch_instances.max_age
// setting: 0, or empty, disables the task.
func touchInstancesMaxAge() (time.Duration, error) {
	const key = "scheduler.task.touch_instances.max_age"
	switch viper.GetString(key) {
	case "", "0":
		return 0, nil
	}
	return parseMaxAgeKey(key)
}

func taskTouchInstances(ctx context.Context, task *Task) error {
	maxAge, err := touchInstancesMaxAge()
	if err != nil || maxAge == 0 {
		return err
	}
	odb := task.DB()
	ids, err := odb.TouchNodeIDs(ctx, touchWithin)
	if err != nil {
		return err
	}
	var (
		errs  []error
		total int64
	)
	// By batches of nodes in their order: the locks of a statement are short,
	// and taken in the same order by the next run.
	for batch := range slices.Chunk(ids, touchBatch) {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		counts, err := odb.TouchInstances(ctx, batch, maxAge)
		for table, n := range counts {
			touchRows.WithLabelValues(table).Add(float64(n))
			total += n
		}
		if err != nil {
			errs = append(errs, err)
		}
	}
	if total > 0 {
		task.Debugf("%d rows of %d nodes moved", total, len(ids))
		if err := odb.Session.NotifyChanges(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}
