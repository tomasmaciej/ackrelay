#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077

if [[ $# -gt 1 || ${1:-} == -* || ( $# == 1 && -z $1 ) ]]; then
    echo "Usage: $0 [local-or-pulled-image]" >&2
    exit 2
fi
for tool in docker go openssl cmp grep mktemp; do
    command -v "$tool" >/dev/null || { echo "Missing tool: $tool" >&2; exit 1; }
done
docker info >/dev/null
work_dir=$(mktemp -d)
suffix=${work_dir##*.}
container="ackrelay-dist-smoke-${suffix}"
probe="${container}-probe"
image=${1:-ackrelay:dist-smoke-${suffix}}
built=false
gateway_created=false
probe_created=false
cleanup() {
    local rc=$?
    trap - EXIT
    if (( rc != 0 )) && [[ $gateway_created == true ]]; then
        echo "Gateway logs (last 100 lines):" >&2
        docker logs --tail 100 "$container" >&2 || true
    fi
    if [[ $probe_created == true ]]; then
        docker rm -f "$probe" >/dev/null 2>&1 || true
    fi
    if [[ $gateway_created == true ]]; then
        docker rm -f "$container" >/dev/null 2>&1 || true
    fi
    if [[ $built == true ]]; then
        docker image rm "$image" >/dev/null 2>&1 || true
    fi
    rm -rf -- "$work_dir"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ $# == 0 ]]; then
    DOCKER_BUILDKIT=1 docker build --pull -t "$image" .
    built=true
fi
# Resolve once to an immutable local image ID, including for a supplied digest.
image_id=$(docker image inspect --format '{{.Id}}' "$image")
read -r os arch user size <<< "$(docker image inspect --format '{{.Os}} {{.Architecture}} {{.Config.User}} {{.Size}}' "$image_id")"
case "$os/$arch" in
    linux/amd64|linux/arm64) ;;
    *) echo "Unsupported image platform: $os/$arch" >&2; exit 1 ;;
esac
printf 'Image: %s\nID: %s\nPlatform: %s/%s; size: %s bytes; user: %s\n' "$image" "$image_id" "$os" "$arch" "$size" "$user"
if [[ $user != 65532:65532 ]]; then
    echo "Unexpected image user: $user" >&2
    exit 1
fi
if [[ $(docker image inspect --format '{{json .Config.Entrypoint}}' "$image_id") != '["/usr/local/bin/ackrelay"]' || $(docker image inspect --format '{{.Config.StopSignal}}' "$image_id") != SIGTERM ]]; then
    echo "Unexpected image entrypoint or stop signal" >&2
    exit 1
fi

# Separate private mounts: the probe does not need the gateway's TLS key.
mkdir -m 755 "$work_dir/runtime" "$work_dir/probe"
CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go test -mod=readonly \
    -tags=container -c -o "$work_dir/probe/smoke.test" ./tests/container
chmod 755 "$work_dir/probe/smoke.test"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
    -nodes -days 1 -subj '/CN=ackrelay-smoke' \
    -addext 'subjectAltName=IP:127.0.0.1' \
    -addext 'basicConstraints=critical,CA:TRUE' \
    -addext 'extendedKeyUsage=serverAuth' \
    -keyout "$work_dir/runtime/server.key" \
    -out "$work_dir/runtime/server.crt"
cp "$work_dir/runtime/server.crt" "$work_dir/probe/server.crt"
cat > "$work_dir/runtime/config.json" <<'JSON'
{
  "grpc": {"addr":"127.0.0.1:50051","insecure":false,"tls_cert_file":"/etc/ackrelay/server.crt","tls_key_file":"/etc/ackrelay/server.key"},
  "http": {"addr":"127.0.0.1:8080","insecure":false,"tls_cert_file":"/etc/ackrelay/server.crt","tls_key_file":"/etc/ackrelay/server.key"},
  "websocket": {"enabled":true,"origins":["127.0.0.1:3000"]},
  "tcp": {"enabled":true,"addr":"127.0.0.1:9000","insecure":false,"tls_cert_file":"/etc/ackrelay/server.crt","tls_key_file":"/etc/ackrelay/server.key"},
  "admin_addr":"127.0.0.1:9090",
  "metrics_enabled":true
}
JSON
# The parent directory is private; only disposable material is readable by UID 65532.
chmod 644 "$work_dir/runtime/"{config.json,server.crt,server.key} "$work_dir/probe/server.crt"
GRPC_SERVICE_TOKEN="$(openssl rand -hex 32)"
TICKET_ACTIVE_KEY=primary
TICKET_KEYS="primary:$(openssl rand -base64 32)"
export GRPC_SERVICE_TOKEN TICKET_ACTIVE_KEY TICKET_KEYS
# Verify CLI flags (-version and -check-config) inside the scratch container.
version_out=$(docker run --rm --platform "$os/$arch" --network none --read-only \
    --cap-drop ALL --security-opt no-new-privileges:true \
    "$image_id" -version)
if [[ $version_out != ackrelay\ * ]]; then
    echo "Unexpected -version output: $version_out" >&2
    exit 1
fi
check_out=$(docker run --rm --platform "$os/$arch" --network none --read-only \
    --cap-drop ALL --security-opt no-new-privileges:true \
    --env GRPC_SERVICE_TOKEN --env TICKET_ACTIVE_KEY --env TICKET_KEYS \
    --volume "$work_dir/runtime:/etc/ackrelay:ro,Z" \
    "$image_id" -check-config -config /etc/ackrelay/config.json)
if [[ $check_out != "configuration valid" ]]; then
    echo "Unexpected -check-config output: $check_out" >&2
    exit 1
fi
printf 'PASS: CLI -version (%s) and -check-config\n' "$version_out"

# Keep all listeners on loopback, including admin. The probe joins this namespace;
# no host ports, external networks, extra image or gateway code changes are needed.
docker create --name "$container" --platform "$os/$arch" --network none --read-only \
    --cap-drop ALL --security-opt no-new-privileges:true \
    --stop-timeout 45 \
    --env GRPC_SERVICE_TOKEN --env TICKET_ACTIVE_KEY --env TICKET_KEYS \
    --volume "$work_dir/runtime:/etc/ackrelay:ro,Z" \
    "$image_id" -config /etc/ackrelay/config.json >/dev/null
gateway_created=true
docker start "$container" >/dev/null

docker create --name "$probe" --platform "$os/$arch" --network "container:$container" --read-only \
    --cap-drop ALL --security-opt no-new-privileges:true \
    --env GRPC_SERVICE_TOKEN \
    --volume "$work_dir/probe:/smoke:ro,Z" \
    --entrypoint /smoke/smoke.test "$image_id" \
    -test.v -test.timeout=90s -test.run '^TestContainerSmoke$' >/dev/null
probe_created=true
docker start -a "$probe"
if [[ $(docker inspect --format '{{.State.ExitCode}} {{.State.OOMKilled}}' "$probe") != '0 false' ]]; then
    echo "Protocol smoke test failed" >&2
    exit 1
fi
docker rm "$probe" >/dev/null
probe_created=false

# Compare the shipped license texts with the source checkout under test.
docker cp "$container:/usr/share/doc/ackrelay/LICENSE" "$work_dir/image-license"
docker cp "$container:/usr/share/doc/ackrelay/NOTICE" "$work_dir/image-notice"
docker cp "$container:/usr/share/doc/ackrelay/THIRD_PARTY_LICENSES" "$work_dir/image-third-party"
cmp LICENSE "$work_dir/image-license"
cmp NOTICE "$work_dir/image-notice"
cmp THIRD_PARTY_LICENSES "$work_dir/image-third-party"
printf 'PASS: embedded license files\n'

# Confirm the gateway was still running, then exercise its declared stop signal.
if [[ $(docker inspect --format '{{.State.Running}}' "$container") != true ]]; then
    echo "Gateway exited before shutdown test" >&2
    exit 1
fi
docker stop --time 45 "$container" >/dev/null
if [[ $(docker inspect --format '{{.State.ExitCode}} {{.State.OOMKilled}}' "$container") != '0 false' ]]; then
    echo "Gateway did not shut down cleanly" >&2
    exit 1
fi
docker logs "$container" > "$work_dir/gateway.log" 2>&1
if ! grep -E '"msg"[[:space:]]*:[[:space:]]*"gateway stopped"' "$work_dir/gateway.log" | grep -Eq '"clean"[[:space:]]*:[[:space:]]*true'; then
    echo "Missing clean shutdown log" >&2
    exit 1
fi
printf 'PASS: clean SIGTERM shutdown\n'
printf 'Container distribution smoke test: PASS\n'
