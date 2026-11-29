# Override with a supported, patched Go release for production builds.
ARG GO_VERSION=1.27.4
FROM golang:${GO_VERSION}-bookworm AS build

ENV GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN go version && go mod download && go mod verify

COPY api/ api/
COPY cmd/ cmd/
COPY internal/ internal/
COPY pkg/ pkg/

RUN CGO_ENABLED=0 go build -mod=readonly -trimpath -o /ackrelay ./cmd/ackrelay

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /ackrelay /usr/local/bin/ackrelay
COPY LICENSE /usr/share/doc/ackrelay/LICENSE
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/ackrelay"]
