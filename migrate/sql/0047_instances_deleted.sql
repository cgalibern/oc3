-- 2026-12-01: the instances a feed or a scrub deletes go to a trash first.
-- Their rows leave their tables at once, as before, but the data linked to
-- them (comp_status, checks_live, saves, resinfo, svcdisks, action_queue) is
-- kept here, in data: an instance a partial report deleted by mistake gets it
-- back when it shows again, its entry then removed. The purge_deleted_instances
-- task deletes the entries older than
-- scheduler.task.purge_deleted_instances.max_age.
CREATE TABLE IF NOT EXISTS instances_deleted (
  svc_id CHAR(36) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
  node_id CHAR(36) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
  deleted_at DATETIME NOT NULL,
  reason VARCHAR(32) NOT NULL COMMENT 'absent_from_report or outdated',
  reported_by CHAR(36) CHARACTER SET ascii COLLATE ascii_general_ci NULL COMMENT 'the node whose report deleted it, NULL for a scrub',
  svcname VARCHAR(255) NOT NULL DEFAULT '' COMMENT 'the names when deleted, for display',
  nodename VARCHAR(255) NOT NULL DEFAULT '',
  svcmon LONGTEXT NOT NULL COMMENT 'the svcmon rows of the instance when deleted, a JSON array',
  data LONGTEXT NOT NULL COMMENT 'its linked rows, a JSON object of the rows by table, given back if it shows again',
  PRIMARY KEY (svc_id, node_id),
  KEY k_deleted_at (deleted_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
