# Override with a supported, patched Go release for production builds.
ARG GO_VERSION=1.27.5
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-bookworm AS build

ENV GOTOOLCHAIN=local
WORKDIR /src
COPY go.mod go.sum ./
RUN go version && go mod download && go mod verify

COPY api/ api/
COPY cmd/ cmd/
COPY internal/ internal/
COPY pkg/ pkg/

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=
ARG REVISION=
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} \
    go build -mod=readonly -trimpath \
    -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${REVISION}" \
    -o /ackrelay ./cmd/ackrelay

FROM scratch
LABEL org.opencontainers.image.title="AckRelay" \
      org.opencontainers.image.description="Real-time event delivery gateway" \
      org.opencontainers.image.source="https://github.com/tomasmaciej/ackrelay" \
      org.opencontainers.image.licenses="Apache-2.0"
COPY --from=build /ackrelay /usr/local/bin/ackrelay
COPY LICENSE NOTICE THIRD_PARTY_LICENSES /usr/share/doc/ackrelay/
USER 65532:65532
STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/ackrelay"]
