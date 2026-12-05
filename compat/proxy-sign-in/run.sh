#!/usr/bin/env bash
# Builds the images, runs every check from a clean state, removes the containers and volumes (the images stay), and
# exits with the client's exit code: 0 only if every check passed.
set -uo pipefail
cd "$(dirname "$0")"

docker compose down -v --remove-orphans >/dev/null 2>&1
docker compose --progress quiet build
build=$?
if [ "$build" -ne 0 ]; then
    echo "build failed ($build)" >&2
    exit "$build"
fi
docker compose up --abort-on-container-exit --exit-code-from client --attach client
code=$?
if [ "$code" -ne 0 ]; then
    echo "--- Squid cache logs (failure) ---"
    docker compose run --rm --no-deps --entrypoint bash proxy -c 'tail -n 30 /logs/*-cache.log' 2>/dev/null || true
fi
docker compose down -v --remove-orphans >/dev/null 2>&1
exit "$code"
