# MIT Kerberos KDC for the made-up realm ULTRATON.TEST. The database is created when the container starts
# (entrypoint.sh), so every run gets fresh keys and a fresh keytab for Squid.
FROM debian:trixie-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends krb5-kdc krb5-admin-server \
    && rm -rf /var/lib/apt/lists/*
COPY krb5.conf /etc/krb5.conf
COPY kdc/kdc.conf /etc/krb5kdc/kdc.conf
COPY kdc/entrypoint.sh /entrypoint.sh
# CRs would break bash and krb5's parser if the files were checked out with CRLF.
RUN sed -i 's/\r$//' /etc/krb5.conf /etc/krb5kdc/kdc.conf /entrypoint.sh \
    && chmod +x /entrypoint.sh \
    && touch /etc/krb5kdc/kadm5.acl
ENTRYPOINT ["/entrypoint.sh"]
