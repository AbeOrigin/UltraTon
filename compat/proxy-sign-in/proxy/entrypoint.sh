#!/bin/bash
# Runs Squid in the foreground with /etc/squid/signin/$SQUID_CONF.conf. Logs go to the shared /logs volume, where the
# client reads them (Squid writes a CONNECT's line when its tunnel ends).
set -euo pipefail
: "${SQUID_CONF:?set SQUID_CONF to negotiate, ntlm or closing}"
conf="/etc/squid/signin/$SQUID_CONF.conf"
chown proxy:proxy /logs
rm -f "/logs/$SQUID_CONF-access.log" "/logs/$SQUID_CONF-cache.log"
squid -k parse -f "$conf"
echo "proxy: squid $(squid -v | head -n1 | awk '{print $4}') with $SQUID_CONF.conf"
exec squid -N -f "$conf"
