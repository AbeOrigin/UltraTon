# The client: Node 24, MIT krb5's kinit/kdestroy, the `kerberos` addon compiled from source (no prebuilt binary is
# downloaded: npm ci runs with --ignore-scripts and node-gyp builds against the image's own Node headers), and the
# checks. UltraTon itself is not copied: docker-compose.yml mounts the repository's src/ read-only, so the checks run
# the branch's TypeScript sources as they are (Node's type stripping).
FROM node:24-trixie-slim AS build
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 make g++ libkrb5-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /harness
COPY client/package.json client/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund \
    && cd node_modules/kerberos \
    && node /usr/local/lib/node_modules/npm/node_modules/node-gyp/bin/node-gyp.js rebuild --nodedir=/usr/local \
    && rm -rf build/Release/obj.target build/Release/.deps

FROM node:24-trixie-slim
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends krb5-user libgssapi-krb5-2 \
    && rm -rf /var/lib/apt/lists/*
COPY krb5.conf /etc/krb5.conf
WORKDIR /harness
COPY --from=build /harness/node_modules ./node_modules
COPY client/package.json client/checks.mjs ./
RUN sed -i 's/\r$//' /etc/krb5.conf checks.mjs
CMD ["node", "/harness/checks.mjs"]
