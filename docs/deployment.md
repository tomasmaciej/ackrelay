# Container deployment

To run AckRelay, you need Docker Engine on Linux (`amd64` or `arm64`), a TLS certificate and its private key, OpenSSL, and a trusted backend. You do not need to install Go. See [SECURITY.md](../SECURITY.md).

## Image

```sh
IMAGE=ghcr.io/tomasmaciej/ackrelay:v0.1.1
docker pull "$IMAGE"
```

Choose a published version from [GitHub Releases](https://github.com/tomasmaciej/ackrelay/releases). Prefer a version tag or digest over `latest`. Docker selects the platform automatically. The image has no shell or system CA bundle and runs as UID/GID `65532:65532`.

## Configuration and TLS

This example uses rootful Docker without user namespace remapping, Linux host networking and TLS-enabled loopback listeners. For rootless Docker or user namespace remapping, adjust file ownership accordingly.

```sh
sudo install -d -m 0750 -o root -g 65532 /etc/ackrelay
sudo install -d -m 0750 -o root -g 65532 /etc/ackrelay/runtime
```

Save the following configuration as `/etc/ackrelay/runtime/config.json`. Replace `app.example.com` with the allowed browser Origin host (including any non-default port, without a scheme). See the [full configuration](../configs/ackrelay.example.json).

```json
{
  "grpc": {
    "addr": "127.0.0.1:50051",
    "insecure": false,
    "tls_cert_file": "/etc/ackrelay/server.crt",
    "tls_key_file": "/etc/ackrelay/server.key"
  },
  "http": {
    "addr": "127.0.0.1:8080",
    "insecure": false,
    "tls_cert_file": "/etc/ackrelay/server.crt",
    "tls_key_file": "/etc/ackrelay/server.key"
  },
  "websocket": {
    "enabled": true,
    "origins": ["app.example.com"]
  },
  "tcp": {
    "enabled": true,
    "addr": "127.0.0.1:9000",
    "insecure": false,
    "tls_cert_file": "/etc/ackrelay/server.crt",
    "tls_key_file": "/etc/ackrelay/server.key"
  },
  "admin_addr": "127.0.0.1:9090",
  "metrics_enabled": true,
  "shutdown_timeout": "40s"
}
```

Install the PEM certificate chain and its matching private key, replacing the source paths below:

```sh
sudo install -m 0640 -o root -g 65532 /path/to/server.crt /etc/ackrelay/runtime/server.crt
sudo install -m 0640 -o root -g 65532 /path/to/server.key /etc/ackrelay/runtime/server.key
sudo chown root:65532 /etc/ackrelay/runtime/config.json
sudo chmod 0640 /etc/ackrelay/runtime/config.json
```

Clients must verify the server certificate against its DNS name or IP and trust the issuing CA. Do not make private keys world-readable.

Generate independent secrets with the following command, which will not overwrite an existing file:

```bash
sudo bash -c '
  set -euo pipefail
  umask 077
  set -o noclobber
  token=$(openssl rand -hex 32)
  key=$(openssl rand -base64 32)
  printf "GRPC_SERVICE_TOKEN=%s\nTICKET_ACTIVE_KEY=primary\nTICKET_KEYS=primary:%s\n" "$token" "$key" > /etc/ackrelay/runtime.env
'
```

Give the service token only to the backend. Clients should receive short-lived tickets, never signing keys or backend credentials. Keep secrets out of source control and logs. Users with privileged access to Docker or the host can read container environment variables.

## Run

```sh
sudo docker run -d --name ackrelay \
  --network host \
  --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --stop-timeout 45 \
  --env-file /etc/ackrelay/runtime.env \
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

Configure restart supervision and resource limits to suit the workload. To stop the container, run `sudo docker stop --time 45 ackrelay`. The stop timeout should exceed `shutdown_timeout`. A normal shutdown exits with code 0. Remove the stopped container before replacing it. Sessions, replay state and outstanding tickets do not survive a restart. The backend is responsible for durable retries.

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
