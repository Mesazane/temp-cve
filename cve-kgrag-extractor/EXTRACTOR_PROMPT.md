# prompt for the extractor agent

Paste everything below the line into a Claude agent running ON the docker host. It writes `extract_stack.py`, runs it, and gives back `stack.json`. Copy both into this folder (`smart-advisor/`), then `./run.sh`.

---

I need a read-only extraction tool for this docker host. It inspects every running container (they're all docker compose stacks) and writes a single `stack.json` in the exact format below. A separate system loads that file into neo4j and uses it for vulnerability triage, so the field names and types have to match exactly.

## what to build

A single file, `extract_stack.py`:

- python 3 standard library only (no pip installs), calls the `docker` CLI with `subprocess` and parses its JSON output (`docker inspect`, `docker image inspect`, `docker network inspect`, `docker version --format '{{json .}}'`, ...)
- `python3 extract_stack.py > stack.json` writes the file, warnings go to stderr
- running containers only
- must work when re-run later on a changed stack, so no hardcoded container names anywhere

Then run it, and check the output against the checklist at the end.

## hard rules

- READ ONLY. Never start, stop, restart, recreate, pull, exec or modify anything. The only exception is the traefik API read described below, and that's GET requests only
- NO SECRETS in the output:
  - never include container environment variables. The only env data allowed is version variables from the IMAGE config (`docker image inspect` → `.Config.Env`) whose name matches `^[A-Z0-9_]*VERSION$`
  - never include basicAuth users/hashes, tokens, passwords, keys or certificates from traefik labels, the traefik API or any config file
  - never include file contents, except `HiddenServicePort` lines from a torrc (see onion services)
- dont send the data anywhere, just write the file
- if something cant be determined, use `null` (or `[]` for lists) and print a warning to stderr. Never guess

## output format (schema "smart-advisor.stack/1")

```json
{
  "schema": "smart-advisor.stack/1",
  "collected_at": "2026-11-12T10:00:00Z",
  "host": {
    "hostname": "myhost",
    "os": "Debian GNU/Linux 12 (bookworm)",
    "kernel": "6.1.0-26-amd64",
    "docker": {"engine": "27.3.1", "containerd": "1.7.22", "runc": "1.1.14", "compose": "2.29.7",
               "build_time": "2024-09-20T11:41:11Z"},
    "interfaces": [
      {"name": "eno1", "addrs": ["192.168.1.10", "fe80::1"]},
      {"name": "wg0",  "addrs": ["10.8.0.1"]}
    ]
  },
  "networks": [
    {"name": "proxy", "driver": "bridge", "internal": false}
  ],
  "containers": [
    {"name": "nextcloud", "project": "nextcloud", "service": "app", "state": "running",
     "image": "nextcloud:35.0", "image_id": "sha256:...",
     "image_tags": ["nextcloud:35.0"], "image_digests": ["nextcloud@sha256:..."],
     "compose_image": "nextcloud:35.0",
     "image_created": "2026-10-28T09:12:44Z", "created": "2026-10-29T18:00:01Z",
     "image_version": "35.0.1", "image_version_source": "env:NEXTCLOUD_VERSION",
     "network_mode": "nextcloud_default", "networks": ["nextcloud_default", "proxy"],
     "ports": [{"host_ip": "0.0.0.0", "host_port": 8080, "container_port": 80, "proto": "tcp"}],
     "mounts": [{"type": "bind", "source": "/srv/nextcloud", "target": "/var/www/html", "rw": true}],
     "privileged": false, "cap_add": [], "pid_mode": ""}
  ],
  "traefik": {
    "container": "traefik",
    "source": "api",
    "exposed_by_default": true,
    "entrypoints": [{"name": "websecure", "address": ":443"}],
    "routers": [
      {"name": "nextcloud@docker", "rule": "Host(`cloud.example.com`)", "entrypoints": ["websecure"],
       "middlewares": ["authelia@docker"], "service": "nextcloud@docker", "provider": "docker",
       "status": "enabled", "implicit": false, "target_container": "nextcloud"}
    ],
    "middlewares": [
      {"name": "authelia@docker", "type": "forwardAuth", "auth_address": "http://authelia:9091/api/verify"}
    ]
  },
  "onion_services": [
    {"tor_container": "tor", "target_container": "website", "target": "website:80"}
  ]
}
```

## field by field

### host

| field | source |
|---|---|
| `hostname` | `hostname` |
| `os` | `PRETTY_NAME` from `/etc/os-release` |
| `kernel` | `uname -r` |
| `docker.engine` | `docker version` → `.Server.Version` |
| `docker.containerd`, `docker.runc` | `docker version` → `.Server.Components[]` with Name `containerd` / `runc`, field `.Version` |
| `docker.compose` | `docker compose version --short` |
| `docker.build_time` | `docker version` → `.Server.BuildTime`, as ISO 8601 |
| `interfaces` | `ip -j addr`: every interface, `addrs` = the `local` of each `addr_info` (plain ip, no prefix length). Include all of them (lo, docker0, br-*, veth* too) |

### networks

Every docker network (`docker network ls` + `docker network inspect`): `name`, `driver`, `internal` (bool).

### containers (one per running container)

| field | source |
|---|---|
| `name` | `.Name` without the leading `/` |
| `project`, `service` | labels `com.docker.compose.project`, `com.docker.compose.service` (null if missing) |
| `state` | `.State.Status` |
| `image` | `.Config.Image`, exactly as is (can be a bare id like `e0eb7c480958`, keep it) |
| `image_id` | `.Image` |
| `image_tags`, `image_digests` | `docker image inspect <image_id>` → `.RepoTags`, `.RepoDigests` (`[]` if none) |
| `compose_image` | the `image:` of that service in the compose project, best effort: `docker compose -p <project> config --format json` run from the label `com.docker.compose.project.working_dir`. null if the compose files arent readable or the service uses `build:` |
| `image_created` | image `.Created` (ISO 8601) |
| `created` | container `.Created` |
| `image_version`, `image_version_source` | 1st choice: image label `org.opencontainers.image.version`, source `"label"`. 2nd: an image `.Config.Env` var matching `^[A-Z0-9_]*VERSION$`, value after `=`, source `"env:<NAME>"` (if several, prefer the one whose prefix matches the image name, e.g. `PG_VERSION` for postgres). Else both null |
| `network_mode` | `.HostConfig.NetworkMode` |
| `networks` | keys of `.NetworkSettings.Networks` |
| `ports` | `.NetworkSettings.Ports`: one entry per HOST binding, `"80/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]` → `{"host_ip": "0.0.0.0", "host_port": 8080, "container_port": 80, "proto": "tcp"}`. Ports are ints. Skip entries with no binding (null). Keep both `0.0.0.0` and `::` if both exist. A container with `network_mode: host` has `[]` here, thats fine |
| `mounts` | `.Mounts[]` → `{"type": .Type, "source": .Source, "target": .Destination, "rw": .RW}` |
| `privileged` | `.HostConfig.Privileged` |
| `cap_add` | `.HostConfig.CapAdd` or `[]` |
| `pid_mode` | `.HostConfig.PidMode` (`""` if empty) |

### traefik (null if theres no traefik container)

Find the traefik container (image repo ends in `traefik`). `container` = its name.

**Prefer the traefik API** (`source: "api"`). Try in this order, GET only:
1. `http://<traefik container ip on any of its networks>:8080/api/...` from the host
2. whatever the routers say the dashboard is on (a router with service `api@internal`), but only if it doesnt need credentials you'd have to read from a secret

Endpoints: `/api/entrypoints`, `/api/http/routers`, `/api/http/services`, `/api/http/middlewares`. TCP routers (`/api/tcp/routers`) too if any exist, same shape, rule as given.

- `entrypoints`: `{"name", "address"}`
- `routers`: `name`, `rule`, `entrypoints`, `middlewares` (`[]` if none), `service`, `provider`, `status`
  - `target_container`: the container the router ends up at. Resolve through `/api/http/services` → `loadBalancer.servers[].url`: match the url's host to a container ip (from `docker inspect` `.NetworkSettings.Networks[*].IPAddress`) or to a container name / compose service name / network alias. If the url is the docker host's own ip + a published port, use the container publishing that port. `null` for `api@internal`, `noop@internal` and anything you cant resolve (warn on stderr)
  - `implicit`: true when the router was created by `exposedByDefault` (provider docker, and that container has NO `traefik.http.routers.*` labels of its own), else false
- `middlewares`: `name`, `type` (as traefik reports it: `forwardAuth`, `basicAuth`, `headers`, ...), `auth_address` = the forwardAuth address, null for other types. NOTHING else from the middleware config
- `exposed_by_default`: from traefik's static config, best effort: the container args (`--providers.docker.exposedByDefault=...`), or the static config file if its bind-mounted and readable on the host (read ONLY that key). Traefik's default is `true`. null if you really cant tell

**Fallback** when the API isnt reachable (`source: "labels"`): build the routers from container labels `traefik.http.routers.<r>.rule|entrypoints|middlewares|service` (target = the labeled container, provider `docker`, status `enabled`, implicit false). If `exposed_by_default` is true, also add an implicit router for every container that shares a network with traefik, has no router labels and no `traefik.enable=false`: name `<container>@docker`, rule `Host(\`<container>\`)`, implicit true. Middlewares from `traefik.http.middlewares.<m>.<type>.*` labels: name + type only (+ `auth_address` for forwardAuth). File-provider routers cant be seen this way, warn about it.

### onion_services ([] if no tor)

For containers that look like tor (image or name contains `tor`), best effort: find a torrc in the container's bind mounts ON THE HOST (dont exec into the container), read only the `HiddenServicePort <virt> <target>` lines. `target` is `host:port`, map the host part to a container (`target_container`, null if not resolvable). Skip silently if theres no readable torrc, but say so in your notes.

## checklist before handing it back

1. `python3 -c 'import json; json.load(open("stack.json"))'` works
2. every container from `docker ps` is in `containers`, nothing extra
3. `grep -iE 'password|secret|token|apikey|api_key|BEGIN .*KEY' stack.json` finds nothing sensitive (ok if it only hits container or image names)
4. every published port from `docker ps` shows up in some container's `ports`
5. every traefik router with a real Host() rule has a `target_container`, or theres a stderr warning explaining why not

Then give me:
- `extract_stack.py`
- `stack.json`
- a short list of anything that came out null / unresolved and why (traefik API reachable or not, exposedByDefault found or not, torrc found or not, routers without a target)
