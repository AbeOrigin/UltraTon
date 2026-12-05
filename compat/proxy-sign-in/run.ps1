# Builds the images, runs every check from a clean state, removes the containers and volumes (the images stay), and
# exits with the client's exit code: 0 only if every check passed.
Set-Location -LiteralPath $PSScriptRoot

docker compose down -v --remove-orphans *> $null
docker compose --progress quiet build
if ($LASTEXITCODE -ne 0) {
    Write-Error "build failed ($LASTEXITCODE)"
    exit $LASTEXITCODE
}
docker compose up --abort-on-container-exit --exit-code-from client --attach client
$code = $LASTEXITCODE
if ($code -ne 0) {
    Write-Output '--- Squid cache logs (failure) ---'
    docker compose run --rm --no-deps --entrypoint bash proxy -c 'tail -n 30 /logs/*-cache.log'
}
docker compose down -v --remove-orphans *> $null
exit $code
