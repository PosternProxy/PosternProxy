#!/usr/bin/env bash
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/build.sh"

fixture_core="$CADDY_VERSION"
fixture_l4="$CADDY_L4_VERSION"
fixture_ratelimit="$CADDY_RATELIMIT_VERSION"
fixture_ntlm="$CADDY_NTLM_VERSION"
fixture_coraza="$CADDY_CORAZA_VERSION"
fixture_caddy() {
    case "$1" in
        version) printf '%s test-build\n' "$fixture_core" ;;
        list-modules)
            printf 'layer4 %s\nhttp.handlers.rate_limit %s\nhttp.reverse_proxy.transport.http_ntlm %s\nhttp.handlers.waf %s\n' "$fixture_l4" "$fixture_ratelimit" "$fixture_ntlm" "$fixture_coraza"
            ;;
        *) return 1 ;;
    esac
}

verify_caddy fixture_caddy
fixture_core=v0.0.0
if verify_caddy fixture_caddy 2>/dev/null; then
    echo 'Accepted an incorrect Caddy version' >&2; exit 1
fi
fixture_core="$CADDY_VERSION"
fixture_ratelimit=
if verify_caddy fixture_caddy 2>/dev/null; then
    echo 'Accepted a missing rate-limit module' >&2; exit 1
fi
fixture_ratelimit=v0.0.0
if verify_caddy fixture_caddy 2>/dev/null; then
    echo 'Accepted an incorrect rate-limit module version' >&2; exit 1
fi
fixture_ratelimit="$CADDY_RATELIMIT_VERSION"
fixture_l4=v0.0.0
if verify_caddy fixture_caddy 2>/dev/null; then
    echo 'Accepted an incorrect L4 module version' >&2; exit 1
fi
fixture_l4="$CADDY_L4_VERSION"
fixture_ntlm=
if verify_caddy fixture_caddy 2>/dev/null; then
    echo 'Accepted a missing NTLM transport module' >&2; exit 1
fi
fixture_ntlm=v0.0.0
if verify_caddy fixture_caddy 2>/dev/null; then
    echo 'Accepted an incorrect NTLM transport module version' >&2; exit 1
fi
fixture_ntlm="$CADDY_NTLM_VERSION"
fixture_coraza=
if verify_caddy fixture_caddy 2>/dev/null; then
    echo 'Accepted a missing Coraza WAF module' >&2; exit 1
fi
fixture_coraza=v0.0.0
if verify_caddy fixture_caddy 2>/dev/null; then
    echo 'Accepted an incorrect Coraza WAF module version' >&2; exit 1
fi
echo 'Caddy build contract checks passed'
