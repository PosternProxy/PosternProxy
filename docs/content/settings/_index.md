---
title: Settings
weight: 160
---

# Settings

Settings shows the controller's **effective non-secret configuration** — every
environment variable in use, its current value, and whether it is overridden or
using the built-in default — alongside the data directory and build version.
Unset variables appear with their default so nothing is hidden. Secrets
(`POSTERNPROXY_JWT_SECRET`) and first-boot-only bootstrap values
(`POSTERNPROXY_ADMIN_EMAIL`, `POSTERNPROXY_ADMIN_PASSWORD`) are never shown.

The values are read-only. The running controller reads its environment from
systemd, Docker, or the shell — not from a config file it can point at — so to
change a value, edit the environment where the controller runs and restart it.
Moving certificate storage requires migrating the existing files first; changing
the environment alone does not move stored material. See
[Installation]({{< relref "/getting-started/installation" >}}#environment-variables)
for the full reference and how and where to set each variable.

Website proxy trust is managed separately under
[Security → Trusted Proxies]({{< relref "/trusted-proxies" >}}). The deprecated
`POSTERNPROXY_CADDY_TRUSTED_PROXIES` environment value is migrated once on upgrade;
its value in Settings does not represent subsequent edits to saved server policies.
Management trust still uses `POSTERNPROXY_TRUSTED_PROXIES`.

The **Controller URL** (`POSTERNPROXY_CONTROLLER_URL`) is the base URL remote
agents connect back to. It is required before adding any remote server — the Add
Server wizard reports when it is missing and blocks submission — and must be an
absolute URL with a scheme and no path, query or fragment (for example
`wss://controller-host:81`). Leave it unset for a single-server deployment. See
[Provisioning]({{< relref "/multi-server/provisioning" >}}) for remote setup.

Default 502/503 HTML is configured separately in [System Pages]({{< relref "/system-pages" >}}).
Server-wide HTTP/2 and TLS validation settings are on each
[server configuration page]({{< relref "/multi-server" >}}#configuring-a-server).

Use [Users]({{< relref "/users" >}}) for accounts,
[Backup]({{< relref "/backup-restore" >}}) for recovery, and **Re-sync** on Servers
for configuration reconciliation. See
[Configuration application status]({{< relref "/multi-server/configuration-status" >}}).
