#!/bin/sh
# tomcat-ssl-reload.sh tells a running Tomcat to read its keystore again, through the sslReload
# command of the Manager. Tomcat keeps all connections. Use it as a hook of a pkcs12 output.
# It needs curl, the Manager application and a user with the role manager-script.
#
# Put the credentials in a netrc file, not on the command line. Give the file the mode 0600 and
# the owner of the client:
#
#   machine 127.0.0.1 login intercert password <password>
#
# The Manager answers with HTTP 200 also when the command fails. The first line of the answer
# starts with "OK" or "FAIL", so the script reads it.
set -eu

url="${TOMCAT_MANAGER_URL:-http://127.0.0.1:8080/manager/text}"
netrc="${TOMCAT_NETRC:-/etc/intercert/tomcat.netrc}"

# Without tlsHostName, Tomcat reloads all SSLHostConfig elements.
reply=$(curl -fsS --max-time 20 --netrc-file "${netrc}" "${url}/sslReload")
case "${reply}" in
OK*) ;;
*)
    echo "sslReload failed: ${reply}" >&2
    exit 1
    ;;
esac
