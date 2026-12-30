# Gateway image

```sh
docker build -f docker/Dockerfile -t lanshare .
docker run --rm \
  --read-only --tmpfs /var/lib/tailscale:uid=10001,mode=0700 \
  --cap-drop ALL \
  -e MESH_AUTHKEY=... \
  -e LANSHARE_GATEWAY_TOKEN=... \
  -e LANSHARE_CONFIG_URL=http://<control-plane>:9443/api/gateway/config \
  -e LANSHARE_AUDIT_URL=http://<control-plane>:9444/api/gateway/audit \
  -p 8443:443 lanshare
```

| variable | required | default |
|---|---|---|
| `MESH_AUTHKEY` | yes: ephemeral, pre-authorized, tagged `tag:lanshare-gw` | |
| `LANSHARE_GATEWAY_TOKEN` | yes: the control plane's `gateway_token` | |
| `LANSHARE_CONFIG_URL` | yes: reached through the mesh | |
| `LANSHARE_AUDIT_URL` | yes: reached through the mesh | |
| `MESH_HOSTNAME` | no | `lanshare-gw` |
| `MESH_SOCKS_PORT` | no | `1055` |
| `RELOAD_PORT` | no | `8080`, loopback only, published to the mesh |
| `MESH_STATE_DIR` | no | `/var/lib/tailscale`, needs a writable tmpfs |

The gateway runs as uid 10001 and binds 443. Docker allows that because it sets
`net.ipv4.ip_unprivileged_port_start=0` inside the container's network
namespace. Other runtimes may need that sysctl set explicitly.

Mesh state is in memory (`--state=mem:`). The auth key is ephemeral, so a
restarted container joins as a new node and the old one is removed. The tmpfs
only holds the daemon's socket and caches.

The gateway exits when the SOCKS5 port stops accepting connections for about
five seconds, and it exits immediately on `SIGTERM`.

## Swapping the mesh

| changes | does not change |
|---|---|
| the `apk add tailscale` line in the Dockerfile | `lib/` and `cli/` |
| the marked block in `entrypoint.sh` | `Socks5Transport`, if the client speaks SOCKS5 |
| `MESH_STATE_DIR` and its tmpfs path | the gateway's flags |
| the mesh policy, re-expressed per design §14.2 | the four rules §14.2 states |
| the `serve` line, or its removal | the gateway's 60 s config poll, which covers its absence |

`grep -ri tailscale lib/ cli/` should print nothing. Anything it finds is a mesh
dependency that has leaked out of this directory.
