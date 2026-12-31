# Gateway image

The gateway runs on any Docker host with a public IP address. lanshare does not
start it for you.

## Run it

Build the image on the host, or build it elsewhere and push it to a registry:

```sh
docker build -f docker/Dockerfile -t lanshare .
```

Put the settings in `gateway.env`, mode 0600:

```sh
MESH_AUTHKEY=...
LANSHARE_GATEWAY_TOKEN=...
LANSHARE_CONFIG_URL=http://<control-plane>:9443/api/gateway/config
LANSHARE_AUDIT_URL=http://<control-plane>:9444/api/gateway/audit
```

`<control-plane>` is the control plane's mesh address. Start `lanshare control`
with `--gateway-listen` and `--audit-listen` on that address, because both default
to loopback.

```sh
docker run -d --name lanshare-gw --restart unless-stopped \
  --read-only --tmpfs /var/lib/tailscale:uid=10001,mode=0700 \
  --cap-drop ALL --security-opt no-new-privileges \
  --log-opt max-size=10m --log-opt max-file=5 \
  --env-file gateway.env \
  -p 443:443 lanshare
```

Set two DNS records, both unproxied:

| name | type | value |
|---|---|---|
| `gw.<share-domain>` | A | the host's public address |
| `*.<share-domain>` | CNAME | `gw.<share-domain>` |

Open only port 443 to the internet, and give a cloud host no role. Apply the mesh
access rules in design §14.2 before the first start.

Stop it with `docker stop lanshare-gw`. That cuts off every guest at once and
leaves the shares in place.

## Settings

| variable | required | default |
|---|---|---|
| `MESH_AUTHKEY` | yes: reusable, ephemeral, pre-authorized, tagged `tag:lanshare-gw` | |
| `LANSHARE_GATEWAY_TOKEN` | yes: the control plane's `gateway_token` | |
| `LANSHARE_CONFIG_URL` | yes: `http` or `https`, reached through the mesh. A name must resolve from the container; private DNS does not | |
| `LANSHARE_AUDIT_URL` | yes: reached through the mesh | |
| `MESH_HOSTNAME` | no | `lanshare-gw` |
| `MESH_TAGS` | only with an OAuth client secret as the key, which needs the tag stated: `tag:lanshare-gw` | |
| `LANSHARE_IDLE_EXIT` | no: exits after this long without a guest, like `15m` | never |
| `MESH_SOCKS_PORT` | no | `1055` |
| `RELOAD_PORT` | no | `8080`, loopback only, published to the mesh |
| `MESH_STATE_DIR` | no | `/var/lib/tailscale`, needs a writable tmpfs |

The gateway runs as uid 10001 and binds 443. Docker allows that because it sets
`net.ipv4.ip_unprivileged_port_start=0` inside the container's network
namespace. Other runtimes may need that sysctl set explicitly.

Mesh state is in memory (`--state=mem:`). The auth key is ephemeral, so a
restarted container joins as a new node and the old one is removed. Every restart
uses the auth key again, so it must be reusable, and a restart after it expires
fails. Replace the key in `gateway.env` before then and recreate the container. The tmpfs
only holds the daemon's socket and caches.

The gateway exits when the SOCKS5 port stops accepting connections for about
five seconds, and it exits immediately on `SIGTERM`. The restart policy brings it
back after the first.

With `LANSHARE_IDLE_EXIT` it also exits, with status 0, when no guest has used it
for that long. Drop `--restart unless-stopped` when you set it, or Docker starts
the container straight back up. On every exit the entrypoint logs out of the mesh
first, waiting at most five seconds, so allow about ten seconds for a stop.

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

`/var/lib/tailscale` and `/tmp` are declared as `VOLUME`s, and the image owns
`/var/lib/tailscale` as uid 10001. With a read-only root filesystem, a runtime
that mounts an empty volume there copies that ownership in, so the gateway user
can write its mesh state.
