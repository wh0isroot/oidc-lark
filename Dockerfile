# syntax=docker/dockerfile:1.7

# --- build stage ---
FROM golang:1.24-alpine AS build
WORKDIR /src

# Cache deps first (rebuilds skip when go.mod/go.sum unchanged).
COPY go.mod go.sum ./
RUN go mod download

# App sources.
COPY . .

# Static binary, trimmed paths, no DWARF.
ENV CGO_ENABLED=0
RUN go build -trimpath -ldflags="-s -w" -o /out/feishu-oidc ./cmd/feishu-oidc

# --- runtime stage ---
# Pin the non-root distroless image by digest.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:1b7b9f0f0e0a1d2155f531db587cc48ec26aaf97ab64364225f5bf18a054e66a
WORKDIR /app

COPY --from=build /out/feishu-oidc /app/feishu-oidc

# Config + key dir mounted at runtime. Distroless has no shell — args explicit.
USER nonroot:nonroot
EXPOSE 8080

ENTRYPOINT ["/app/feishu-oidc"]
CMD ["-config", "/app/configs/config.yaml"]
