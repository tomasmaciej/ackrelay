# Contributing to AckRelay

## Development setup

Use Go 1.27.4 for the qualified development build, or a compatible supported patch release, Git and Bash. The minimum Go version is defined in `go.mod`. Install `protoc` when changing the Protobuf contract (Fedora: `sudo dnf install protobuf-compiler`). The generation script installs pinned Go generator versions into a temporary directory.

```sh
go mod download
go build -mod=readonly ./...
```

Generated Go bindings under `api/gen` and `go.sum` belong in version control. For an incomplete local snapshot, regenerate the bindings and run `go mod tidy` before building. Do not run `go mod tidy` automatically during normal builds.

## Checks before submitting

Format changed Go files with `gofmt -w`, then run:

```sh
go mod tidy -diff
go mod verify
go vet ./...
go test -race -count=1 ./...
go build -mod=readonly ./...
```

Scan source and executable using the pinned scanner version from CI (install outside the project module). On systems using automatic Go toolchain selection, expose the selected toolchain to the scanner directly:

```sh
go_root=$(go env GOROOT)
(
    export PATH="$go_root/bin:$PATH"
    export GOTOOLCHAIN=local
    go install golang.org/x/vuln/cmd/govulncheck@v1.10.0
    scanner="$(go env GOPATH)/bin/govulncheck"
    "$scanner" -show verbose ./...
    build_dir=$(mktemp -d)
    trap 'rm -rf -- "$build_dir"' EXIT
    CGO_ENABLED=0 go build -mod=readonly -trimpath -o "$build_dir/ackrelay" ./cmd/ackrelay
    "$scanner" -mode=binary "$build_dir/ackrelay"
)
```

The commands assume the default `GOBIN`; otherwise use the installed binary from your configured directory. CI runs both scans as well. Review module-level advisories even if no vulnerable symbols are reachable.

Run full gateway integration tests separately when working on transport or lifecycle behavior:

```sh
go test -race -count=5 -run='^TestGateway' ./internal/app
```

For changes to framing, run the focused benchmarks and fuzz tests:

```sh
go test ./pkg/protocol/tcp -run='^$' -bench=. -benchmem -count=5
go test ./pkg/protocol/tcp -run='^$' -fuzz='^FuzzReadFrame$' -fuzztime=60s
go test ./pkg/protocol/tcp -run='^$' -fuzz='^FuzzFrameRoundTrip$' -fuzztime=60s
```

Test resource limits, cancellation, concurrent access and failure paths when relevant. Prefer meaningful contract tests over coverage targets. Avoid timing-dependent sleeps and fixed-port reservation races. Report performance changes with reproducible benchmarks and the Go version and hardware used.

For deployment changes, validate the development Compose configuration and run the local container smoke test described in README. Do not expose plaintext listeners or print credentials.

## Protocol and public API changes

The Protobuf source in `api/proto` is the canonical contract. Regenerate after changing it:

```sh
bash scripts/generate-proto.sh
go mod tidy
git diff -- api/proto api/gen go.mod go.sum
```

Commit the source and corresponding generated files together. Put public contract comments in the `.proto` source, including documentation-only changes. Never edit generated Go code manually or post-process it to add comments. Do not reuse removed field numbers or change wire meanings silently. Document incompatible changes to Protobuf, WebSocket JSON, native TCP framing or public Go APIs. Preserve existing behavior where possible. CI checks the regenerated bindings (ignoring only the protoc version comment), dependency consistency, tests and a local container smoke test.

## Design principles

- Preserve backend-owned durability; AckRelay manages transient connections and delivery attempts, not the business data store.
- Prefer simple, idiomatic Go and explicit ownership of goroutines, streams and resources.
- Bound queues, memory, connection admission and concurrent work. Do not trade safety for an unmeasured optimization.
- Reuse public protocol primitives rather than duplicate framing or encoding logic.
- Keep internal server models private. Add public API only where it serves a concrete integration contract.
- Keep dependencies minimal and explain any new dependency or abstraction.

## Submitting changes

Keep changes focused. Explain the problem, intended behavior, compatibility impact and tests run. Update the existing README, security guidance and example configuration when relevant. Do not commit credentials, private configuration, internal business data, or sensitive payloads. Treat vulnerability reports as private; see [SECURITY.md](SECURITY.md).

Contributions intentionally submitted for inclusion in AckRelay are licensed under the Apache License, Version 2.0, as described in section 5 of [LICENSE](LICENSE), unless explicitly stated otherwise. Submit only material you have the right to contribute and preserve applicable third-party license and attribution notices.
