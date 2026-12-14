# Builds hedgerow-proxy, the hedgerow CLI and the demo alert sink.
# pg_query_go needs cgo, so the build stage uses the full Go image.
FROM golang:1.27-trixie AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -trimpath -ldflags="-s -w" -o /out/ ./cmd/hedgerow-proxy ./cmd/hedgerow ./cmd/alert-sink ./tools/mongobench

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /var/lib/hedgerow hedgerow \
    && mkdir -p /secrets /var/lib/hedgerow /etc/hedgerow \
    && chown hedgerow /secrets /var/lib/hedgerow && chmod 700 /secrets
COPY --from=build /out/ /usr/local/bin/
USER hedgerow
WORKDIR /var/lib/hedgerow
ENTRYPOINT ["hedgerow-proxy"]
CMD ["-policy", "/etc/hedgerow/hedgerow.yaml"]
