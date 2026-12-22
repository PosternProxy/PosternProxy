---
title: Multi-Server
weight: 150
bookCollapseSection: true
---

# Multi-Server

PosternProxy supports managing multiple remote proxy servers from a single central UI. Each remote server runs a lightweight `posternproxy-agent` binary that connects back to the controller.

## Architecture

```
Browser → PosternProxy Controller (:81) → REST API → SQLite
                                               ↓
                          ┌────────────────────────────────────┐
                          │         WebSocket Hub              │
                          ├──────────────┬─────────────────────┤
                          ↓              ↓
                    Agent (Server A)   Agent (Server B)
                          ↓              ↓
                        Caddy            Caddy
```

The agent makes an **outbound** WebSocket connection to the controller and needs
no inbound agent port. Open the node's actual HTTP/HTTPS, stream, and SSH ports
as required. The bundle includes the agent and Caddy; no controller service is
needed on a remote node.

## Adding a server

1. Go to **Servers** in the sidebar (admin only)
2. Click **+ Add Server**
3. Fill in the connection details:

| Field | Description |
|---|---|
| **Name** | Display name for the server |
| **Hostname / IP** | Address for SSH provisioning |
| **SSH Port** | Default: 22 |
| **SSH User** | Root or passwordless sudo |
| **Authentication** | Password or private key |

4. Start provisioning and inspect its output. Read the
   [provisioning prerequisites]({{< relref "/multi-server/provisioning" >}})
   first, including artifact architecture and advertised controller URL.

{{< figure src="/images/screenshots/add-server.png" alt="Add Remote Server wizard with an example name and documentation IP" caption="Unsaved SSH setup example. No credentials have been entered and provisioning has not started." >}}

## Provisioning

During provisioning, PosternProxy streams real-time output to the **terminal panel** in the wizard. The provisioner:

1. Verifies the remote architecture and matching local agent/Caddy artifacts
2. Uploads private credential and checksum files
3. Runs the native agent installer with dedicated users and hardened services
4. Preserves existing SSH settings and firewall rules
5. Starts `caddy` and `posternproxy-agent`
6. Waits for authentication and acknowledgement of the desired configuration

Manual enrollment skips SSH and displays a one-time private JSON credential for
`posternproxy-agent install`. See the provisioning guide below.

<!-- TODO: Screenshot — Provisioning terminal panel showing live log output -->

Once correctly configured, the agent authenticates to the controller WebSocket
endpoint. Check connection status and the separate desired/applied configuration
status; script completion alone does not establish readiness.

See [Provisioning]({{< relref "/multi-server/provisioning" >}}) for full details.

## Server list

The Servers page shows all registered servers:

| Column | Description |
|---|---|
| **Name** | Display name, linking to server configuration; hostname or IP appears underneath |
| **Status** | Online / Offline / Provisioning / Error |
| **TLS Validation** | Self validation or the selected remote validator |
| **Agent** | Agent version for remote nodes; controller version for Local |
| **Caddy version** | Local: installed binary configured by `POSTERNPROXY_CADDY_BIN`; remote: reported by the agent |
| **Uptime** | Controller runtime for local; agent runtime for remote servers |
| **Last seen** | Time of last heartbeat |
| **Routes** | Number of proxy hosts, stream hosts, etc. |
| **Actions** | Configure icon; re-sync icon for remote agents (disabled while offline) |

{{< figure src="/images/screenshots/servers.png" alt="Servers list showing a local controller and a pending example remote server, with configure and re-sync icons" caption="Disposable local fixture with a manually enrolled example record. No remote agent is connected; runtime values reflect only the fixture." >}}

Uptime resets when the controller or agent restarts; it is not machine or Caddy
process uptime. The local Caddy version is unknown if its configured binary is
missing or unreadable. It describes the installed artifact, which can differ
from an already running or separately hosted Caddy instance. Local availability
is checked independently through the configured Caddy admin API.

## Configuring a server

Click a server name or its **Configure** gear icon to open its configuration page.
The page shows runtime versions, connection status, uptime and routes, followed by
HTTP/2, TLS validation and access log settings. Remote servers also have connection settings,
configuration re-sync, enrollment rotation and removal controls. SSH-managed
servers offer **Redeploy**; manually enrolled agents do not. Local servers only
show settings relevant to the controller.

{{< figure src="/images/screenshots/server-configuration.png" alt="Server configuration page grouping overview, HTTP protocol, TLS validation, connection settings, agent maintenance and removal" caption="A manually enrolled, pending example server in a disposable controller. No SSH provisioning or remote connection has taken place." >}}

The list keeps a compact **Re-sync** icon for remote agents, disabled while they
are offline. Icons have hover labels and accessible names for keyboard and
screen-reader use. Configuration application status remains separate from
connection status and a successful sync request.

> [!NOTE]
> If remote agents connect to the controller through a controller-managed Caddy proxy host (for example `https://proxy.example.com/ws/agent`), saving changes on the local server reloads Caddy and briefly closes active proxied WebSocket connections. Agents automatically reconnect within 1–2 seconds; those brief disconnect/reconnect pairs in **Security Events** are expected.

## Assigning resources to servers

When creating or editing a proxy host, redirection host, stream host, or dead host, a **Server** dropdown lets you assign the resource to a specific server (or leave it on the local server).

The controller saves desired configuration for the selected server and reconciles
it through that server's agent. Offline changes persist in the database and are
coalesced into current state on reconnect.

## Server selector

A **Server** picker in the sidebar selects the server for resource views. There
is no combined **All Servers** option in the current picker.

## Offline handling

If an agent goes offline:
- Its status changes to **Offline** in the Servers list
- Check the Servers page for its connection status
- Desired configuration and its revision persist in the controller database
- On reconnect, the controller sends a **full sync** to ensure the agent is up to date

## Re-provisioning

Open the server configuration page and choose **Agent maintenance → Redeploy** to re-run SSH provisioning. This can be used for:
- Updating the agent binary after a PosternProxy upgrade
- Reapplying security hardening after OS changes
- Recovering from a broken agent installation

Redeploy rotates credentials, disconnects the old agent, and preserves firewall rules. Review the provisioning prerequisites before using it on an existing host.

## Removing a server

Open the server configuration page, choose **Remove Server**, and confirm to remove its record from PosternProxy. This does not uninstall the agent from the remote server; you must do that manually:

```bash
# For a manually installed posternproxy-agent service:
systemctl disable --now posternproxy-agent
```

Historical installations may use `caddyproxy-agent` instead. Remove binaries,
service files, and credentials only after confirming which paths your node uses.
Deleting a server does not reassign its hosts to Local: move or delete assigned
resources first, or foreign-key references can prevent deletion. The Local server
cannot be deleted.
