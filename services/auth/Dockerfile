# syntax=docker/dockerfile:1

# Build stage: static binary cross-compiled for the target platform. pgx is pure
# Go, so no CGO toolchain is needed.
FROM --platform=$BUILDPLATFORM golang:1.26 AS build
ARG TARGETOS=linux
ARG TARGETARCH
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build \
    -trimpath -ldflags="-s -w" \
    -o /out/dot-auth ./services/auth/cmd/auth

# Runtime stage: distroless, non-root, no shell.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/dot-auth /usr/local/bin/dot-auth
USER nonroot:nonroot
EXPOSE 50051 8080
ENTRYPOINT ["/usr/local/bin/dot-auth"]
