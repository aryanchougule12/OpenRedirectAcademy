# Multi-stage build for the Go net/http redirect fixture.
# The module uses only the Go standard library, so the build needs no network
# access beyond the base image. The Compose integration job builds and exercises
# this image; local Docker verification requires a Docker-capable environment.
FROM golang:1.27@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
WORKDIR /src
COPY redirect_academy/go_service/go.mod ./
COPY redirect_academy/go_service/main.go ./
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off
RUN go build -o /out/goservice .

FROM gcr.io/distroless/static-debian12@sha256:d75cdd72874d4790092fcb1b058493ecf6bb5bf2b2b897045b00ff01d91843f2
WORKDIR /app
COPY --from=build /out/goservice ./goservice
ENV GO_BIND=0.0.0.0 GO_PORT=8191 GO_ORIGIN=http://localhost:8191 ATTACKER_ORIGIN=http://localhost:8183
EXPOSE 8191
# Health: `goservice --check` performs an HTTP GET of /health and exits non-zero
# on failure (usable as a compose healthcheck test).
ENTRYPOINT ["./goservice"]

