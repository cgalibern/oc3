package scheduler

import (
	"context"
	"errors"
	"time"

	"github.com/spf13/viper"

	"github.com/opensvc/oc3/cdb"
)

// TaskPurgeDeletedInstances deletes the instances in the trash for
// scheduler.task.purge_deleted_instances.max_age (24h by default) with the
// linked data their entries hold: compliance status, checks, saves, resource
// info, disks and queued actions (see cdb.TrashInstances). It first puts back
// the data of the instances showing again whose restore failed. With a max
// age of 0 the feeds and the scrubs delete the instances at once, and the
// task only empties what the trash still holds.
var TaskPurgeDeletedInstances = Task{
	name:    "purge_deleted_instances",
	desc:    "delete the instances in the trash for scheduler.task.purge_deleted_instances.max_age (default 24h), with their compliance, checks, saves, resource info, disks and queued actions",
	period:  10 * time.Minute,
	fn:      taskPurgeDeletedInstances,
	timeout: 5 * time.Minute,
}

// purgeDeletedBatch is how many instances of the trash a run of statements
// purges.
const purgeDeletedBatch = 200

// deletedInstancesMaxAge returns the scheduler.task.purge_deleted_instances.max_age
// setting: 0, or empty, for no trash.
func deletedInstancesMaxAge() (time.Duration, error) {
	return cdb.ParseDeletedInstancesMaxAge(viper.GetString(cdb.DeletedInstancesMaxAgeKey))
}

func taskPurgeDeletedInstances(ctx context.Context, task *Task) error {
	maxAge, err := deletedInstancesMaxAge()
	if err != nil {
		return err
	}
	// With no trash, the instances put in it before still go, as soon as
	// they are a minute old.
	if maxAge == 0 {
		maxAge = time.Minute
	}
	odb := task.DB()
	var (
		errs   []error
		purged int
	)
	// The instances back in svcmon still in the trash: a restore failed.
	if ids, err := odb.DeletedInstancesBack(ctx, purgeDeletedBatch); err != nil {
		errs = append(errs, err)
	} else if len(ids) > 0 {
		if err := odb.RestoreInstances(ctx, ids); err != nil {
			errs = append(errs, err)
		} else {
			task.Infof("%d instances restored from the trash", len(ids))
		}
	}
	for ctx.Err() == nil {
		ids, err := odb.DeletedInstancesExpired(ctx, maxAge, purgeDeletedBatch)
		if err != nil {
			errs = append(errs, err)
			break
		}
		if len(ids) == 0 {
			break
		}
		if err := odb.PurgeDeletedInstances(ctx, ids); err != nil {
			errs = append(errs, err)
			break
		}
		purged += len(ids)
		if len(ids) < purgeDeletedBatch {
			break
		}
	}
	if purged > 0 {
		task.Infof("%d instances purged from the trash", purged)
	}
	if err := odb.Session.NotifyChanges(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}
