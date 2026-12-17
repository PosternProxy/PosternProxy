---
title: System Pages
weight: 155
---

# System Pages

Administrators can set default **502 Bad Gateway** and **503 Service Unavailable**
HTML under **System → System Pages**. These defaults apply across the controller
and all remote servers. Leaving a field blank preserves the bundled page.

{{< figure src="/images/screenshots/system-pages.png" alt="System Pages editor with example 502 and 503 HTML and Use built-in page buttons" caption="Unsaved system-page examples in a disposable controller. These defaults have not been applied to any server." >}}

## Set or reset a default

1. Open **System Pages** in the System section of the sidebar.
2. Enter a full HTML document for either status. Each system page accepts up to
   **128 KiB** of HTML; it is served as `text/html; charset=utf-8`.
3. Click **Save System Pages**.
4. Check [configuration application status]({{< relref "/multi-server/configuration-status" >}})
   for every affected server. Offline agents receive the current defaults when
   they reconnect.

To reset a default, click **Use built-in page** for that status and save. Clearing
the field has the same effect. Host-specific custom pages remain in place.

## Which page is served?

| Response | Page selection, in priority order |
|---|---|
| Caddy-generated proxy-host 502/503 error | Host custom page → system custom page → bundled proxy error page |
| Disabled proxy host configured to return 503 | Host custom 503 page → system custom 503 page → bundled proxy error page |
| Parked domain returning 502/503 | Host custom body → system custom page → bundled parked-domain page |
| Parked domain returning another status | Host custom body → bundled parked-domain page |

Ordinary error responses returned successfully by an upstream pass through
unchanged. These defaults customize Caddy-generated errors and configured static
responses. TLS passthrough hosts cannot serve these HTTP pages.

See [Custom Error Pages]({{< relref "/proxy-hosts/custom-error-pages" >}}) for host
overrides and disabled-host responses, and [Parked Domains]({{< relref "/dead-hosts" >}})
for static pages.

## Saving and remote application

Saving a system default queues a configuration revision for every server. The
controller sends the page HTML within the normal Caddy configuration, including
updates delivered to remote agents over their outbound connection. The remote
server can serve the page without fetching it from the controller.

An apply failure leaves the saved defaults in place and displays an error. Check
the affected server and retry synchronization; do not assume a successful save
means every server has applied the change. Blank defaults keep the existing
built-in pages, including their current branding and theme behavior.

Pages are public HTML. Keep credentials and private information out of them.
Inline assets work without extra requests; external images, fonts and scripts
require the visitor to reach those services. Settings and host choices are
included in [configuration backups]({{< relref "/backup-restore" >}}).
