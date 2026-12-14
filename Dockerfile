FROM node:22.23.4-alpine@sha256:fe4f6d74e20370acb04ad889077d14d0f64a9c8ea6a42bc60cddf1e844699914 AS web
WORKDIR /src/web
COPY web/package*.json ./
RUN npm ci
COPY web/ ./
RUN npm run build \
    && mkdir -p /lic \
    && npm ls --omit=dev --all --parseable | tail -n +2 | while read -r d; do \
       n=$(echo "${d#/src/web/node_modules/}" | tr / _); \
       for f in "$d"/LICENSE* "$d"/license* "$d"/NOTICE*; do [ -f "$f" ] && cp "$f" "/lic/$n-$(basename "$f")"; done; \
       true; \
    done

# Trivy is built from its release tag instead of copied from the official image: the official 0.76.2 binary still carries
# golang.org/x/crypto v0.58.0 (GO-2026-5932), golang.org/x/net v0.62.0 (CVE-2026-97044, CVE-2026-97047), OpenTelemetry
# v1.46.0 (CVE-2026-128085), klauspost/compress v1.20.1 (CVE-2026-116591) and an older Go standard library.
# Same build flags as upstream's goreleaser.yml.
FROM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS trivy
ARG TRIVY_VERSION=0.76.2
ARG TRIVY_COMMIT=3f6334d223b52188324af3b9923b4249cd206652
WORKDIR /src
RUN apk add --no-cache git \
    && git clone -q --depth 1 --branch "v${TRIVY_VERSION}" https://github.com/aquasecurity/trivy . \
    && [ "$(git rev-parse HEAD)" = "$TRIVY_COMMIT" ] \
    && go get github.com/klauspost/compress@v1.20.5 golang.org/x/crypto@v0.60.0 golang.org/x/net@v0.64.0 go.opentelemetry.io/otel/sdk@v1.47.0 go.opentelemetry.io/otel/trace@v1.47.0 && go mod tidy \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -extldflags '-static' -X github.com/aquasecurity/trivy/pkg/version/app.ver=${TRIVY_VERSION}" -o /trivy ./cmd/trivy \
    && /trivy --version

FROM golang:1.27.5-alpine@sha256:373193bcdbf03ded14f4fce730caddd5fd877bebf719d7829c50a75589e45c8d AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/web/dist ./web/dist
ARG VERSION=1.8.1
# DB-backed tests need JASCA_TEST_DATABASE_URL and are skipped here; they run against PostgreSQL before release.
RUN go vet ./... && go test ./... && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/jasca . \
    && mkdir -p /out/tmp /out/licenses && chmod 1777 /out/tmp && cp /usr/local/go/LICENSE /out/licenses/Go-LICENSE \
    && go list -m -f '{{.Path}}|{{.Dir}}' all | while IFS='|' read -r name dir; do \
       [ -n "$dir" ] || continue; \
       find "$dir" -maxdepth 1 -type f \( -iname 'LICENSE*' -o -iname 'NOTICE*' \) | while read -r f; do cp "$f" "/out/licenses/$(echo "$name" | tr / _)-$(basename "$f")"; done; \
    done
# Apache-2.0 asks for the license text and a note of what was changed.
COPY --from=trivy /src/LICENSE /out/licenses/Trivy-LICENSE
RUN printf 'Trivy 0.76.2 (c) Aqua Security Software Ltd., licensed under the Apache License 2.0 (Trivy-LICENSE).\nBuilt from the source of that release (https://github.com/aquasecurity/trivy) with four changes: github.com/klauspost/compress raised to v1.20.5, golang.org/x/crypto raised to v0.60.0, golang.org/x/net to v0.64.0 and the OpenTelemetry modules to v1.47.0.\n' > /out/licenses/Trivy-NOTICE.txt
# npm packages shipped in the bundle
COPY --from=web /lic/ /out/licenses/
COPY --from=web /src/web/node_modules/pretendard/dist/LICENSE.txt /out/licenses/Pretendard-OFL.txt
COPY --from=trivy /trivy /out/usr/local/bin/trivy

FROM scratch
ARG VERSION=1.8.1
LABEL org.opencontainers.image.title="jasca" org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.source="https://github.com/spsp4755/jasca"
COPY --from=build /out/ /
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
ENV JASCA_ADDR=0.0.0.0:8080 TMPDIR=/tmp
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["/jasca", "--healthcheck"]
ENTRYPOINT ["/jasca"]
