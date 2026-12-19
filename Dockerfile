FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder

WORKDIR /src
COPY go.mod ./
COPY main.go main_test.go ./

RUN CGO_ENABLED=0 GOOS=linux go test -vet=all -race=false ./... && \
    CGO_ENABLED=0 GOOS=linux go build \
      -trimpath \
      -buildvcs=false \
      -ldflags="-s -w" \
      -o /out/plex-oauth-bridge .

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

COPY --from=builder /out/plex-oauth-bridge /plex-oauth-bridge

USER nonroot:nonroot
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD ["/plex-oauth-bridge", "-healthcheck"]

ENTRYPOINT ["/plex-oauth-bridge"]
