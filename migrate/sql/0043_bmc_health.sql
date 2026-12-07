-- 2026-11-20: the health of the components of the servers (processors,
-- memory, storage, power supplies, fans, temperatures), read by the oc3-bmc
-- pollers at bmc.health_interval. health is the worst of the components of a
-- BMC ('' until read); bmc_health holds their list (JSON of bmc.Health),
-- rewritten only when it changes (digest).
ALTER TABLE bmc_endpoints
  ADD COLUMN IF NOT EXISTS health VARCHAR(16) NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS last_health DATETIME NULL;

CREATE TABLE IF NOT EXISTS bmc_health (
  endpoint_id INT NOT NULL,
  components MEDIUMTEXT NOT NULL,
  digest CHAR(32) NOT NULL,
  changed DATETIME NOT NULL,
  PRIMARY KEY (endpoint_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_general_ci;
