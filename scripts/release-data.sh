#!/bin/sh
# Run from the repository root after building the service image.
set -eu
tag=${1:?usage: release-data.sh vX.Y.Z}
kev=known_exploited_vulnerabilities.json
epss=epss_scores-current.csv.gz
if [ -n "${JASCA_RELEASE_DATA_DIR:-}" ]; then
    for file in db.tar.gz javadb.tar.gz "$kev" "$epss"; do
        cp "$JASCA_RELEASE_DATA_DIR/$file" release/
    done
else
    (cd release && oras pull ghcr.io/aquasecurity/trivy-db:2 && oras pull ghcr.io/aquasecurity/trivy-java-db:1)
    curl -fsSL --retry 3 "https://www.cisa.gov/sites/default/files/feeds/$kev" -o "release/$kev"
    curl -fsSL --retry 3 "https://epss.empiricalsecurity.com/$epss" -o "release/$epss"
fi
cd release
for archive in db.tar.gz javadb.tar.gz "$epss"; do
    gzip -t "$archive"
done
grep -q '"vulnerabilities"' "$kev"
sha256sum "jasca-$tag.tar.gz" jasca.yaml db.tar.gz javadb.tar.gz "$kev" "$epss" DEPLOY-OFFLINE.md RELEASE-NOTES.md > SHA256SUMS
