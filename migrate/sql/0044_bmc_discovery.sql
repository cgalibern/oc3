-- 2026-11-23: the discoveries of BMC: a range of addresses a poller probes,
-- once (run_requested) or every every_s seconds, by the unauthenticated
-- Redfish service root, the HPE and Dell BMC found declared with the
-- credentials, the certificate setting and the poller of the discovery. The
-- BMC are matched to their node by serial at their first collect.
CREATE TABLE IF NOT EXISTS bmc_discoveries (
  id INT NOT NULL AUTO_INCREMENT,
  addresses VARCHAR(1024) NOT NULL,
  scheme VARCHAR(8) NOT NULL DEFAULT 'https',
  port INT NOT NULL DEFAULT 443,
  poller_id INT NULL,
  credential_id INT NULL,
  insecure TINYINT(1) NOT NULL DEFAULT 1,
  every_s INT NOT NULL DEFAULT 0,
  run_requested DATETIME NULL,
  last_run DATETIME NULL,
  last_error TEXT NULL,
  probed INT NOT NULL DEFAULT 0,
  found INT NOT NULL DEFAULT 0,
  declared INT NOT NULL DEFAULT 0,
  created_by VARCHAR(255) NOT NULL DEFAULT '',
  created DATETIME NOT NULL,
  updated DATETIME NOT NULL,
  PRIMARY KEY (id),
  KEY idx_bmc_discoveries_poller_id (poller_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
