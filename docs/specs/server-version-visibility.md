# Server version visibility

- **Size:** Small
- **Zone:** Servers / Agent protocol
- **Status:** Built

## Goal

The Servers dashboard should show, for every managed server, the Caddy version,
the agent version (remote servers) and the controller version (the local row).
Before this change only the local controller's Caddy version appeared; remote
rows showed "—" in the Caddy column, and no version of the agent or controller
was surfaced.

## Problem

Two unrelated gaps produced the same blank-version symptom:

1. **Remote Caddy version was never detected.** The controller reads its local
   Caddy version from the binary's Go build info. The agent instead tried to
   read a `Server: Caddy/<version>` HTTP response header from the Caddy admin
   API. Caddy does not populate that header by default, so the agent always
   reported an empty Caddy version and the dashboard showed "—".
2. **Agent and controller versions were not reported at all.** The status
   heartbeat carried only the Caddy version, and the dashboard had no column for
   the agent build; the controller version was available only on the Settings
   page.

## Approach

- Give the agent a Caddy binary path via `POSTERNPROXY_CADDY_BIN`, set by the
  systemd installer to the installed binary location. The agent reads the Caddy
  version from that binary's build info — the same reliable method the
  controller uses — and falls back to the admin-API header probe when no path is
  configured (e.g. a Docker deployment where Caddy runs in another container, so
  such deployments report an empty version rather than a wrong one).
- Add an `agent_version` field to the status heartbeat. The agent fills it from
  its own build version. The controller persists it to a new `servers` column
  and returns it in the servers API. The field is omit-empty on the wire and the
  stored value is preserved when a heartbeat omits it, so an older agent that
  predates the field does not blank a previously known version.
- Surface the controller's own build version on the local server row at
  read-time (it has no agent and nothing is stored for it).
- The dashboard gains one **Agent** column: remote rows show the agent version;
  the local row shows the controller version, tagged to distinguish it.

## Compatibility

- Backward compatible: an older agent simply omits `agent_version`; its row
  shows "—" for the agent until it is upgraded. The Caddy-version fix only takes
  effect once the agent is reinstalled with the binary path in its unit.
- One additive migration adds the nullable-with-default `agent_version` column;
  no existing column or row is rewritten.

## Validation

- Frontend production build and type-check.
- Go build and the agent-protocol, server-service and installer-template tests.
