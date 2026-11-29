# syntax=docker/dockerfile:1

# Build stage: static binary, no CGO (the SQLite driver is pure Go).
FROM golang:1.26 AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath -ldflags="-s -w" \
    -o /out/dot-auth ./services/auth/cmd/auth

# Runtime stage: distroless, non-root, no shell. SQLite deployments need a
# writable /data volume; Postgres deployments run fully read-only.
FROM gcr.io/distroless/static-debian12:nonroot
WORKDIR /data
COPY --from=build /out/dot-auth /usr/local/bin/dot-auth
USER nonroot:nonroot
EXPOSE 50051 8080
ENTRYPOINT ["/usr/local/bin/dot-auth"]
