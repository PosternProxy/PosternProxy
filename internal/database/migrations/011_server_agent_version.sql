-- The agent's own build version, reported in its status heartbeat alongside
-- the Caddy version. Empty until a heartbeat from an agent new enough to send
-- the field arrives; older agents and the local controller row leave it blank.
ALTER TABLE servers ADD COLUMN agent_version TEXT NOT NULL DEFAULT '';
