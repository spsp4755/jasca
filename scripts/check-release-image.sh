#!/bin/sh
# Scan the archive users download, including both Go binaries, with its companion database.
set -eu
tag=${1:?usage: check-release-image.sh vX.Y.Z}
engine=${CONTAINER_ENGINE:-docker}
cd "$(dirname "$0")/../release"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/db"
tar -xzf db.tar.gz -C "$tmp/db" trivy.db metadata.json
chmod 755 "$tmp" "$tmp/db"
chmod 644 "$tmp/db/trivy.db" "$tmp/db/metadata.json"
"$engine" run --rm --network none --entrypoint /usr/local/bin/trivy \
    -v "$tmp:/cache:ro" -v "$PWD/jasca-$tag.tar.gz:/image.tar.gz:ro" "jasca:$tag" \
    image --input /image.tar.gz --cache-dir /cache --cache-backend memory --skip-db-update --skip-java-db-update \
    --offline-scan --skip-version-check --disable-telemetry --scanners vuln \
    --severity HIGH,CRITICAL --exit-code 1
