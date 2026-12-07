-- 2026-12-01: an action can be queued with a deadline to be taken by its
-- agent: a reboot or a shutdown of a node that is off would otherwise wait
-- for it, and run when it boots, days later. An action past expires_at is
-- never handed out, and is cancelled. NULL: no deadline.
ALTER TABLE action_queue ADD COLUMN IF NOT EXISTS expires_at DATETIME NULL DEFAULT NULL;
