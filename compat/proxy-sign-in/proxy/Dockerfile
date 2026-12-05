# Squid from Debian's packages, with its own helpers: negotiate_kerberos_auth and ntlm_fake_auth.
# One image, three containers: SQUID_CONF picks negotiate.conf, ntlm.conf or closing.conf.
FROM debian:trixie-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends squid \
    && rm -rf /var/lib/apt/lists/* \
    && test -x /usr/lib/squid/negotiate_kerberos_auth \
    && test -x /usr/lib/squid/ntlm_fake_auth
COPY krb5.conf /etc/krb5.conf
COPY proxy/*.conf proxy/common.inc /etc/squid/signin/
COPY proxy/entrypoint.sh /entrypoint.sh
RUN sed -i 's/\r$//' /etc/krb5.conf /etc/squid/signin/* /entrypoint.sh && chmod +x /entrypoint.sh
EXPOSE 3128
ENTRYPOINT ["/entrypoint.sh"]
