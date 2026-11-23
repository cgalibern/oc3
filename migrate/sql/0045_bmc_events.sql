-- 2026-11-23: the entries of the logs of events of the servers, the IML of
-- the HPE iLO and the SEL of the Dell iDRAC, read by the oc3-bmc pollers at
-- bmc.events_interval since the newest entry kept of each log. An entry is
-- kept once: its BMC, its log, its id and its date (a log cleared numbers its
-- entries again). node_id is the node of the BMC when the entry was read.
-- The trim task removes the entries older than the retention of the table,
-- scheduler.task.trim.table.bmc_events.retention (365 days by default).
ALTER TABLE bmc_endpoints
  ADD COLUMN IF NOT EXISTS last_events DATETIME NULL;

CREATE TABLE IF NOT EXISTS bmc_events (
  id BIGINT NOT NULL AUTO_INCREMENT,
  endpoint_id INT NOT NULL,
  node_id CHAR(36) CHARACTER SET ascii COLLATE ascii_general_ci NULL,
  log VARCHAR(8) NOT NULL,
  entry_id VARCHAR(64) NOT NULL,
  created DATETIME NOT NULL,
  severity VARCHAR(16) NOT NULL,
  message_id VARCHAR(128) NOT NULL DEFAULT '',
  message VARCHAR(1024) NOT NULL DEFAULT '',
  sensor VARCHAR(64) NOT NULL DEFAULT '',
  repaired TINYINT(1) NOT NULL DEFAULT 0,
  collected DATETIME NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY idx_bmc_events_entry (endpoint_id, log, entry_id, created),
  KEY idx_bmc_events_node (node_id, created),
  KEY idx_bmc_events_created (created)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
