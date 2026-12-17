# Private controller CA for remote agents

- **Status:** Implemented; merged on 2026-12-16 for v0.2.2-beta. Installs against a
  real remote host (systemd, Docker and Windows) are not yet verified
- **Context:** [ADR 0004](../adr/0004-outbound-only-agent.md) (outbound-only
  agent), [ADR 0009](../adr/0009-certificate-isolation.md) (certificate isolation)

## Problem

When the controller is published with a certificate from a private CA, the agent
installer stops with `x509: certificate signed by unknown authority`. The agent
trusts only its host's CA store, and no enrollment path can deliver another CA.

## Acceptance criteria

1. With `POSTERNPROXY_CONTROLLER_CA_FILE` set to a PEM file, SSH (systemd and
   Docker) provisioning, manual enrollment and Windows installation all give the
   agent that CA. The installer's preflight and the agent's WebSocket both use it.
2. The host's CA store stays trusted, so a controller can move to a public
   certificate without re-enrolling.
3. Chain and hostname verification are never disabled. There is no skip option.
4. The CA applies only to the agent's connection to the controller. It is not
   added to the host's store or to Caddy.
5. A missing, oversized or invalid file, or one containing anything other than
   certificates (such as a private key), blocks enrollment with a clear reason
   before a server record is created or a token is rotated. The file's contents
   never appear in the error.
6. Without the setting, enrollment output and agent behaviour are unchanged.
7. An untrusted controller certificate produces a message naming both likely
   causes: a missing intermediate and an unconfigured private CA.
8. Reinstalling an agent without a CA removes one set by an earlier enrollment.

## Contract

- Controller: `POSTERNPROXY_CONTROLLER_CA_FILE`, a PEM bundle of at most 16 KiB.
  It is read on each enrollment, so a replaced file needs no restart.
- Enrollment JSON: optional `controller_ca`, the PEM bundle in base64.
- Agent: `POSTERNPROXY_CONTROLLER_CA`, holding the same base64 value. One line is
  representable in systemd, Docker and Windows service environments alike.

## Limits

- Changing the file does not update enrolled agents. To replace a CA, put the old
  and new certificates in the file, redeploy or re-enroll each agent, and only
  then change the controller's certificate.
- An agent older than this change rejects enrollment JSON containing
  `controller_ca`. SSH provisioning already requires matching versions.
