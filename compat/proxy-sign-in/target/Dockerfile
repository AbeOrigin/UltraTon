# A tiny HTTPS server (HTTP/1.1 and HTTP/2) answering JSON. Its CA and certificate are made when the container starts
# (entrypoint.sh) and the CA is shared with the client, which trusts it through `tls.ca`.
FROM node:24-trixie-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends openssl \
    && rm -rf /var/lib/apt/lists/*
COPY target/server.mjs target/entrypoint.sh /target/
RUN sed -i 's/\r$//' /target/* && chmod +x /target/entrypoint.sh
ENTRYPOINT ["/target/entrypoint.sh"]
