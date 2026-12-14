# Container Deployment

To run AckRelay, you need Docker Engine on Linux (`amd64` or `arm64`), a TLS certificate and its private key, OpenSSL, and a trusted backend. You do not need to install Go. See [SECURITY.md](../SECURITY.md) and [configuration reference](configuration.md).

## Image

```sh
IMAGE=ghcr.io/tomasmaciej/ackrelay:v0.2.0
docker pull "$IMAGE"
```

Choose a published version from [GitHub Releases](https://github.com/tomasmaciej/ackrelay/releases). Prefer a version tag or digest over `latest`. Docker selects the platform automatically. The image has no shell or system CA bundle and runs as UID/GID `65532:65532`.

## Configuration, TLS and file-based secrets

This example uses rootful Docker without user namespace remapping, Linux host networking and TLS-enabled loopback listeners. Storing secrets in mounted files (`service_token_file`, `keys_file`) instead of environment variables enables zero-downtime rotation via `SIGHUP`. For rootless Docker or user namespace remapping, adjust file ownership accordingly.

```sh
sudo install -d -m 0750 -o root -g 65532 /etc/ackrelay
sudo install -d -m 0750 -o root -g 65532 /etc/ackrelay/runtime
```

Save the following configuration as `/etc/ackrelay/runtime/config.json`. Replace `app.example.com` with the allowed browser `Origin` host (including any non-default port, without a scheme). Add `tls_client_ca_file` under `grpc` if you enable gRPC mTLS; `connection_max_age` bounds HTTP/2 connection lifetime so retired client CAs expire promptly. See [`configs/ackrelay.example.json`](../configs/ackrelay.example.json) for all fields.

```json
{
  "grpc": {
    "addr": "127.0.0.1:50051",
    "insecure": false,
    "tls_cert_file": "/etc/ackrelay/server.crt",
    "tls_key_file": "/etc/ackrelay/server.key",
    "service_token_file": "/etc/ackrelay/service-tokens.txt",
    "connection_max_age": "30m"
  },
  "http": {
    "addr": "127.0.0.1:8080",
    "insecure": false,
    "tls_cert_file": "/etc/ackrelay/server.crt",
    "tls_key_file": "/etc/ackrelay/server.key"
  },
  "websocket": {
    "enabled": true,
    "allow_query_ticket": false,
    "origins": ["app.example.com"]
  },
  "tcp": {
    "enabled": true,
    "addr": "127.0.0.1:9000",
    "insecure": false,
    "tls_cert_file": "/etc/ackrelay/server.crt",
    "tls_key_file": "/etc/ackrelay/server.key"
  },
  "ticket": {
    "keys_file": "/etc/ackrelay/ticket-keys.json"
  },
  "admin_addr": "127.0.0.1:9090",
  "metrics_enabled": true,
  "shutdown_timeout": "40s"
}
```

Set `"allow_query_ticket": true` temporarily if you still have legacy WebSocket clients passing `?ticket=` in the URL, and monitor `ackrelay_ws_auth_total` before disabling it.

Install the PEM certificate chain and its matching private key, replacing the source paths below:

```sh
sudo install -m 0640 -o root -g 65532 /path/to/server.crt /etc/ackrelay/runtime/server.crt
sudo install -m 0640 -o root -g 65532 /path/to/server.key /etc/ackrelay/runtime/server.key
sudo chown root:65532 /etc/ackrelay/runtime/config.json
sudo chmod 0640 /etc/ackrelay/runtime/config.json
```

Clients must verify the server certificate against its DNS name or IP and trust the issuing CA. Do not make private keys or secret files world-readable.

Generate independent file-based secrets with the following command, which will not overwrite existing files:

```bash
sudo bash -c '
  set -euo pipefail
  umask 027
  set -o noclobber
  token=$(openssl rand -hex 32)
  key=$(openssl rand -base64 32)
  printf "%s\n" "$token" > /etc/ackrelay/runtime/service-tokens.txt
  printf "{\"active_key\":\"k1\",\"keys\":{\"k1\":\"%s\"}}\n" "$key" > /etc/ackrelay/runtime/ticket-keys.json
  chown root:65532 /etc/ackrelay/runtime/service-tokens.txt /etc/ackrelay/runtime/ticket-keys.json
  chmod 0640 /etc/ackrelay/runtime/service-tokens.txt /etc/ackrelay/runtime/ticket-keys.json
'
```

Give the service token only to the backend. Clients should receive short-lived tickets, never signing keys or backend credentials. Keep secrets out of source control and logs.

## Validate configuration before starting

Run a pre-flight check using the container image itself to validate JSON syntax, limits, secret files, TLS key pairs and any configured client CA bundle without binding network ports:

```sh
sudo docker run --rm \
  --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --volume /etc/ackrelay/runtime:/etc/ackrelay:ro,Z \
  "$IMAGE" -check-config -config /etc/ackrelay/config.json
```

A valid setup prints `configuration valid` and exits with code `0`.

## Run

```sh
sudo docker run -d --name ackrelay \
  --network host \
  --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --stop-timeout 45 \
  --volume /etc/ackrelay/runtime:/etc/ackrelay:ro,Z \
  "$IMAGE" -config /etc/ackrelay/config.json
```

The `:Z` option applies a private SELinux label to the dedicated mount. Omit or adjust it on hosts where this is not appropriate. With host networking, the container shares the host network namespace, so port publishing is not needed. To accept remote clients, configure the WSS and TCP listener addresses and firewall rules. Keep gRPC on a trusted network and the administration listener on loopback. Adjust direct-peer source limits for clients behind NAT or proxies. The repository's plaintext Compose example is for development only.

```sh
curl -fsS http://127.0.0.1:9090/healthz
curl -fsS http://127.0.0.1:9090/readyz
curl -fsS http://127.0.0.1:9090/metrics
sudo docker logs --tail 100 ackrelay
```

Configure restart supervision and resource limits to suit the workload. To stop the container, run `sudo docker stop --time 45 ackrelay`. The stop timeout should exceed `shutdown_timeout`. A normal shutdown exits with code 0. Remove the stopped container before replacing it. Sessions, replay state, revocation watermarks and outstanding tickets do not survive a restart. The backend is responsible for durable retries.

## Live certificate and credential rotation (`SIGHUP`)

You can rotate TLS certificates, gRPC client CA bundles, gRPC service tokens and ticket signing keys without restarting the container or dropping active sessions:

1. **Stage replacements atomically** in `/etc/ackrelay/runtime/` (write to a temporary file with `0640` / `root:65532` in the same directory, then `mv` into place so the container never reads a half-written file).
   - For **service tokens**, list both old and new tokens (up to 4 lines) in `service-tokens.txt` during backend rollout, then remove the old token on a second reload.
   - For **ticket keys**, add the new key ID and switch `active_key` while keeping the previous key in `keys` for at least `TICKET_MAX_TTL + TICKET_CLOCK_SKEW` before removing it. Always use fresh key IDs.
   - For **gRPC mTLS client CAs**, combine old and new CA PEMs into one bundle during client certificate rollout, then retire the old CA once backends reconnect (aided by a bounded `connection_max_age`).
2. **Validate before reloading** using `-check-config` (optional but recommended).
3. **Trigger the live reload:**

```sh
sudo docker kill -s HUP ackrelay
```

4. **Verify the outcome** via structured logs and Prometheus metrics:

```sh
sudo docker logs --tail 20 ackrelay
curl -fsS http://127.0.0.1:9090/metrics | grep -E 'ackrelay_(reloads_total|last_reload_)'
```

Confirm `ackrelay_last_reload_success 1` and a `gateway reloaded` log entry. If any file is invalid or incompatible, AckRelay logs `gateway reload failed`, increments `ackrelay_reloads_total{outcome="error"}`, and keeps all previously active certificates and credentials intact.

## Verify release artifacts

Download the assets for the selected release into an empty directory:

```sh
sha256sum --check SHA256SUMS
REF=$(cat image-digest.txt)
docker buildx imagetools inspect "$REF"
docker pull "$REF"
docker image inspect --format '{{.Os}}/{{.Architecture}} {{.Id}}' "$REF"
```

Confirm that the reference identifies the expected AckRelay registry digest, that both Linux platforms are present, and that the local image ID matches `image-id-amd64.txt` or `image-id-arm64.txt`. Set `IMAGE` to the verified digest reference for deployment. Registry manifest digests and local configuration IDs are different identifiers.

Releases include a CycloneDX SBOM and a vulnerability report for each architecture. Scan results reflect the vulnerabilities known at the time of scanning. Checksums and digests verify integrity, not the identity of the publisher, so obtain the verification files from a trusted release. Signed attestations are not provided.

To run an optional smoke test, execute `bash scripts/smoke-container.sh "$REF"` from the matching source checkout with Docker, Go, Bash and OpenSSL. The test uses disposable TLS material and credentials, not production secrets.
