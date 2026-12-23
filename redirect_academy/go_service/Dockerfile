# Multi-stage build for the Go net/http redirect fixture.
# The module uses only the Go standard library, so the build needs no network
# access beyond the base image. UNVERIFIED: no Docker daemon was available in
# the development environment to build or run this image.
FROM golang:1.27 AS build
WORKDIR /src
COPY redirect_academy/go_service/go.mod ./
COPY redirect_academy/go_service/main.go ./
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off
RUN go build -o /out/goservice .

FROM gcr.io/distroless/static-debian12
WORKDIR /app
COPY --from=build /out/goservice ./goservice
ENV GO_BIND=0.0.0.0 GO_PORT=8191 GO_ORIGIN=http://localhost:8191 ATTACKER_ORIGIN=http://localhost:8183
EXPOSE 8191
# Health: `goservice --check` performs an HTTP GET of /health and exits non-zero
# on failure (usable as a compose healthcheck test).
ENTRYPOINT ["./goservice"]
