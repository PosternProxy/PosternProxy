---
title: Custom Error Pages
weight: 6
---

# Custom Error Pages

PosternProxy can serve custom HTML for errors raised within Caddy's HTTP
handling. The UI exposes 502 and 503 pages. Ordinary error-status
responses returned successfully by an upstream are not intercepted by this
server-level error handler.

## Configuration

Open **Advanced Settings → Errors** in the Add/Edit Proxy Host modal. The page
contains the disabled-host response preference and two custom HTML panels:

| Code | Meaning | Common cause |
|---|---|---|
| 502 | Bad Gateway | Upstream is down or returned an invalid response |
| 503 | Service Unavailable | Upstream is overloaded or in maintenance mode |

Paste HTML into the relevant textarea. Blank fields inherit the corresponding system default, falling back to PosternProxy's bundled error pages. An upstream's ordinary 404 response passes through unchanged.

The bundled pages display the PosternProxy logo and automatically follow the
visitor's system light or dark theme, including preference changes while the page
is open. Styles and both logo variants are embedded in the response; no JavaScript
or connection to the controller is required. Custom HTML controls its own branding
and theme behavior.

{{< figure src="/images/screenshots/custom-error-pages.png" alt="Errors tab with Return HTTP 503 when disabled selected and custom 502 and 503 HTML" caption="Unsaved host-specific 502 and 503 examples, with the disabled-host 503 preference selected." >}}

## Example 502 page

```html
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Service Unavailable</title>
  <style>
    body { font-family: sans-serif; text-align: center; padding: 4rem; }
    h1 { font-size: 3rem; color: #e53e3e; }
  </style>
</head>
<body>
  <h1>502</h1>
  <p>This service is temporarily unavailable. Please try again in a few moments.</p>
</body>
</html>
```

## How it works

PosternProxy generates a Caddy `handle_errors` block at the HTTP server level. Each error page becomes a route that matches on both:

1. The **host** (domain name of the proxy host)
2. The **error status code**

Host-specific overrides remain scoped to that host. System defaults apply to all
hosts that have no override for the corresponding status.

## Notes

- [NTLM authentication passthrough]({{< relref "/proxy-hosts" >}}#ntlm-authentication-passthrough) rejects a custom 401 page, including one supplied through the API, a backup, or a history snapshot. This tab edits 502 and 503 pages.
- Error pages are served with the original error status code (Caddy does not change it to 200).
- The `Content-Type` header is set to `text/html; charset=utf-8`.
- Error pages can include inline CSS and JavaScript. External resources (fonts, scripts) will load only if the client has network access to them, which may not be true if the error is caused by a network partition.
- There is no file upload — the HTML is stored directly in the database.

## System defaults

Administrators can open [System Pages]({{< relref "/system-pages" >}}) under **System** to set default 502 and 503 HTML
for every server. Host-specific custom HTML takes priority. Blank system defaults
keep the existing built-in pages. Each system page accepts up to 128 KiB of HTML.
Parked domains returning 502 or 503 inherit the same defaults unless they have a
custom body; other parked statuses keep their bundled pages.

Saving sends configuration updates to the controller's Caddy and connected remote
agents. Offline agents receive current defaults on reconnect. Check **Servers**
for application status; a save does not mean every agent has applied it yet.
Clearing a system page and saving restores the built-in fallback.

## Disabling a proxy host

Click **Enabled** in the host list and choose **Return HTTP 503 Service Unavailable**
to keep a maintenance response available while disabling proxying. It uses the
host's custom 503 page, then the system default, then the bundled page. Existing
HTTP/HTTPS and certificate settings are retained. Re-enable the host to resume
proxying. The choice is also available in **Advanced Settings → Errors**.

{{< figure src="/images/screenshots/disabled-host.png" alt="Disable Proxy Host dialog with Return HTTP 503 Service Unavailable selected for maintenance.example.com" caption="An unconfirmed disable choice for a saved local example host. Its custom 503 page will be used if the change is applied." >}}

**Remove from routing** retains the previous disable behavior; the server's
unmatched-domain behavior then applies. TLS passthrough hosts only support
removal because PosternProxy does not terminate their TLS. Disabled 503 pages
are public and do not run the host's upstream authentication, custom locations,
WAF or advanced route configuration.
