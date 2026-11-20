-- 2026-11-20: the BMC (HPE iLO, Dell iDRAC) of the servers, read by Redfish by
-- the oc3-bmc pollers, optional programs apart from the collector, when
-- bmc.enable is set. The collector holds what to read and with which
-- credentials, receives the inventories, and applies them to the nodes by the
-- rules of their properties.

-- A poller, an oc3-bmc instance: it signs in as the user user_id, and reads
-- the BMC assigned to it, on the management network of its site.
CREATE TABLE IF NOT EXISTS bmc_pollers (
  id INT NOT NULL AUTO_INCREMENT,
  name VARCHAR(64) NOT NULL,
  site VARCHAR(64) NOT NULL DEFAULT '',
  user_id INT NOT NULL,
  version VARCHAR(64) NOT NULL DEFAULT '',
  last_seen DATETIME NULL,
  created DATETIME NOT NULL,
  updated DATETIME NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uk_bmc_pollers_name (name),
  UNIQUE KEY uk_bmc_pollers_user_id (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- A credentials profile of BMC: the user in clear, the password sealed with
-- the safe master key (safe.SealSecret, label "bmc-credential:<id>").
CREATE TABLE IF NOT EXISTS bmc_credentials (
  id INT NOT NULL AUTO_INCREMENT,
  name VARCHAR(64) NOT NULL,
  username VARCHAR(128) NOT NULL DEFAULT '',
  secrets MEDIUMBLOB NULL,
  secrets_key_id VARCHAR(64) NULL,
  secrets_wrapped_key VARBINARY(512) NULL,
  updated_by VARCHAR(255) NOT NULL DEFAULT '',
  created DATETIME NOT NULL,
  updated DATETIME NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uk_bmc_credentials_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- A BMC to read. node_id is the node it is the controller of, set by the
-- operator or by the first inventory (serial, host name). state is the
-- outcome of the last collect: new, ok, pending (changes to approve),
-- unreachable, auth_failed, error, unmatched, mismatch. approved is set once
-- an operator applied the first changes: the next ones apply alone.
CREATE TABLE IF NOT EXISTS bmc_endpoints (
  id INT NOT NULL AUTO_INCREMENT,
  address VARCHAR(255) NOT NULL,
  node_id CHAR(36) CHARACTER SET ascii COLLATE ascii_general_ci NULL,
  credential_id INT NULL,
  poller_id INT NULL,
  insecure TINYINT(1) NOT NULL DEFAULT 1,
  state VARCHAR(16) NOT NULL DEFAULT 'new',
  last_error TEXT NULL,
  last_collect DATETIME NULL,
  refresh_requested DATETIME NULL,
  approved TINYINT(1) NOT NULL DEFAULT 0,
  created_by VARCHAR(255) NOT NULL DEFAULT '',
  created DATETIME NOT NULL,
  updated DATETIME NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uk_bmc_endpoints_address (address),
  KEY idx_bmc_endpoints_node_id (node_id),
  KEY idx_bmc_endpoints_poller_id (poller_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- The rule of a node property set by the BMC (owned, fill, off), overriding
-- the default of the property (bmc.DefaultRules).
CREATE TABLE IF NOT EXISTS bmc_field_rules (
  field VARCHAR(64) NOT NULL,
  rule VARCHAR(8) NOT NULL,
  updated_by VARCHAR(255) NOT NULL DEFAULT '',
  updated DATETIME NOT NULL,
  PRIMARY KEY (field)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- The last inventory of a BMC, normalized to the node properties (JSON of
-- bmc.Inventory).
CREATE TABLE IF NOT EXISTS node_bmc (
  endpoint_id INT NOT NULL,
  node_id CHAR(36) CHARACTER SET ascii COLLATE ascii_general_ci NULL,
  inventory TEXT NOT NULL,
  collected DATETIME NOT NULL,
  PRIMARY KEY (endpoint_id),
  KEY idx_node_bmc_node_id (node_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;

-- Who wrote a property of a node last, of those a BMC may set: agent, bmc or
-- user, and the BMC or the user.
CREATE TABLE IF NOT EXISTS node_field_sources (
  node_id CHAR(36) CHARACTER SET ascii COLLATE ascii_general_ci NOT NULL,
  field VARCHAR(64) NOT NULL,
  source VARCHAR(8) NOT NULL,
  detail VARCHAR(255) NOT NULL DEFAULT '',
  updated DATETIME NOT NULL,
  PRIMARY KEY (node_id, field)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
