#!/bin/bash
# Creates the realm, the user alice and the proxies' service principals, writes Squid's keytab to the shared volume,
# then runs the KDC in the foreground. All credentials are made up for this harness.
set -euo pipefail

REALM=ULTRATON.TEST
rm -f /shared/kdc-ready /shared/squid.keytab

if [ ! -f /var/lib/krb5kdc/principal ]; then
    kdb5_util create -s -r "$REALM" -P harness-master-key >/dev/null
fi
kadmin.local -q "addprinc -pw alice-password alice@$REALM" >/dev/null
# One service principal per proxy that offers Negotiate, named as the client names the proxy.
for host in proxy.ultraton.test closing-proxy.ultraton.test; do
    kadmin.local -q "addprinc -randkey HTTP/$host@$REALM" >/dev/null
    kadmin.local -q "ktadd -k /shared/squid.keytab HTTP/$host@$REALM" >/dev/null
done
# Squid's helpers run as the proxy user: the keytab must be readable by it. A test keytab, nothing else.
chmod 644 /shared/squid.keytab
touch /shared/kdc-ready
echo "kdc: realm $REALM ready"
exec krb5kdc -n
