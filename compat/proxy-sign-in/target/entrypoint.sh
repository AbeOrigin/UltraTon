#!/bin/bash
# A throwaway CA and a certificate for target.ultraton.test, then the server. The CA's certificate goes to the shared
# volume for the client; its key never leaves this container.
set -euo pipefail
rm -f /shared/target-ready /shared/ca.pem
mkdir -p /target/tls && cd /target/tls
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "/CN=UltraTon proxy sign-in harness CA" -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/CN=target.ultraton.test" -keyout key.pem -out req.csr 2>/dev/null
printf 'subjectAltName=DNS:target.ultraton.test\nextendedKeyUsage=serverAuth\n' > ext.cnf
openssl x509 -req -in req.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile ext.cnf -out cert.pem 2>/dev/null
cp ca.pem /shared/ca.pem
exec node /target/server.mjs
