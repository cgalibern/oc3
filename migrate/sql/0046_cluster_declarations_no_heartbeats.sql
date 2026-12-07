-- 2026-11-30: the collector no longer declares the heartbeats of the clusters
-- it onboards nodes into: a cluster bootstrapped takes the om3 defaults, and
-- its heartbeats are set in its own configuration.
ALTER TABLE cluster_declarations DROP COLUMN IF EXISTS heartbeats;
