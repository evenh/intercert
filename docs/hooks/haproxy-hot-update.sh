#!/bin/sh
# haproxy-hot-update.sh gives the new certificate to a running HAProxy through the runtime API.
# HAProxy needs no reload, and it keeps all connections. Use it as a hook of a pem-bundle output.
# intercert runs it after each new certificate. It needs socat and a stats socket with
# "level admin" in the global section of HAProxy:
#
#   stats socket /run/haproxy/admin.sock mode 660 level admin
#
# The runtime API can only change a certificate that HAProxy has already loaded. For a new
# certificate, reload HAProxy once: systemctl reload haproxy.
set -eu

socket="${HAPROXY_SOCKET:-/run/haproxy/admin.sock}"
bundle="${INTERCERT_BUNDLE_PATH:?INTERCERT_BUNDLE_PATH is not set. Use a pem-bundle output.}"

send() {
    socat - "UNIX-CONNECT:${socket}"
}

# The payload is the key and the chain. An empty line ends it.
reply=$({
    printf 'set ssl cert %s <<\n' "${bundle}"
    cat "${bundle}"
    printf '\n'
} | send)
case "${reply}" in
*"Transaction created"*) ;;
*)
    echo "set ssl cert failed: ${reply}" >&2
    exit 1
    ;;
esac

reply=$(printf 'commit ssl cert %s\n' "${bundle}" | send)
case "${reply}" in
*"Success!"*) echo "HAProxy uses the new certificate ${bundle}" ;;
*)
    echo "commit ssl cert failed: ${reply}" >&2
    exit 1
    ;;
esac
