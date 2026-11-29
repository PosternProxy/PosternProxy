---
title: Settings
weight: 160
---

# Settings

Administrators can view the active **Caddy Admin API URL**, **Certificate
Storage Path**, and **Controller URL** in Settings. These values are read-only and
reflect the actual service environment. Attempts to change them through the API
return an explicit error rather than saving values that do not affect the running
services.

Change `POSTERNPROXY_CADDY_API` or `POSTERNPROXY_CERT_DIR` in
`/etc/posternproxy/config.env`, then restart the controller. Moving certificate
storage requires migrating the source files and database path references first;
changing the environment alone does not move existing material.

The **Controller URL** is the base URL remote agents connect back to, set with
`POSTERNPROXY_CONTROLLER_URL`. It is required before adding any remote server —
the Add Server wizard reports when it is missing and blocks submission. It must be
an absolute URL with a scheme and no path, query or fragment (for example
`wss://controller-host:81`). Leave it unset for a single-server deployment. See
[Installation]({{< relref "/getting-started/installation" >}}#environment-variables)
for the environment reference and
[Provisioning]({{< relref "/multi-server/provisioning" >}}) for remote setup.

Use [Users]({{< relref "/users" >}}) for accounts,
[Backup]({{< relref "/backup-restore" >}}) for recovery, and **Re-sync** on Servers
for configuration reconciliation. See
[Configuration application status]({{< relref "/multi-server/configuration-status" >}}).
