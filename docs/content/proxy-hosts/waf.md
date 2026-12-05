---
title: Web Application Firewall
weight: 5
---

# Web Application Firewall

A proxy host can inspect HTTP requests with Coraza and the OWASP Core Rule Set.
The control is on the **Security** tab. It is off for new hosts and for hosts
saved before the WAF columns existed.

## Modes

| Mode | Behavior |
|---|---|
| **Detection** | The request continues. Matched rule IDs are written to the Caddy log. |
| **Blocking** | A request the ruleset marks is denied. Matched rule IDs are still logged. |

Detection is the mode selected when the WAF is first enabled. Blocking is the
choice when a false positive is less costly than letting the request through.

The WAF cannot inspect TLS passthrough traffic. Saving a host with both enabled
is rejected.

## Ruleset

The controller embeds one CRS release and writes it onto each server when
configuration is applied. Servers do not download rules. The same files are
used for every host; the per-host choice is only whether the engine detects or
blocks.

There is no control for paranoia level, per-host rule exclusions, or a
ruleset update inside the product. Changing the ruleset means shipping a new
PosternProxy version.

A host with the WAF left off does not add a WAF handler to the generated
configuration.

## Reading matched rule IDs

Rule IDs are logged by Caddy, not stored in the PosternProxy audit log. On a
systemd install:

```bash
journalctl -u caddy -f
```

A match is a line from the `http.handlers.waf` logger. The message includes the
rule ID, for example `942100`. The controller does not show a WAF event list.

## What this does not do

The WAF inspects HTTP requests on hosts where it is enabled. It does not absorb
volumetric attacks, and it does not replace an edge filter or CrowdSec IP
reputation. See
[CrowdSec remediation (enterprise)]({{< relref "/guides/crowdsec-enterprise" >}})
and the home-lab guide's host-level section.
