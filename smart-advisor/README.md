# smart-advisor : patch advisor that rebuilds the docker host in neo4j by itself

The first version of this (advisor, removed now) needed u to type the whole stack into a cypher file by hand (which container is internet facing, what product it is, what traefik routes...). This one gets it from the real host instead:

1. `extract_stack.py` runs ON the docker host and dumps what docker knows into `stack.json` (containers, compose projects, published ports, networks, mounts, traefik routers + middlewares, host interfaces, docker engine version)
2. `./run.sh` loads that file into neo4j as a graph, and **derives** the facts advisor used to need typed in (role, product, exposure, reach, behind SSO, root on host) with rules
3. then a MYCIN certainty factor engine ranks every CVE that hits the stack

Pure cypher, no APOC. The only non-cypher bit is `tools/json2param.py` (stdlib python), which turns the json into a cypher-shell `:param`.

```
./run.sh                         # stack.json + overrides.json -> load, derive, infer, report
./run.sh other.json              # a different stack file
OVR=mine.json ./run.sh           # a different overrides file
./run.sh facts                   # what it derived about every container + WHY (check this first)
./run.sh report
./run.sh explain CVE-2022-0543
./run.sh test                    # 48 asserts on a fake stack (wipes the last real run, re-run after)
./run.sh reset
```

## getting stack.json

The extractor lives in `../cve-kgrag-extractor/` and runs ON the docker host, steps 4 and 5 in the top-level README. `EXTRACTOR_PROMPT.md` in there is the prompt it was written from (a Claude agent on the docker host wrote `extract_stack.py` from it: read only, stdlib python, no secrets in the output).

`tests/stack.json` is a full example of the format.

## files

| file | what |
|---|---|
| `stack.json` | from the extractor (not in git, it has the real hostname, ips and domains) |
| `overrides.json` | the stuff docker CANT know, typed by hand (see below) |
| `00_reset.cypher` | deletes only smart-advisor nodes |
| `01_load.cypher` | stack.json → graph, as-is |
| `02_knowledge.cypher` | image rules, patch rules, attack stages |
| `03_derive.cypher` | raw docker facts → role / products / exposure / reach / behind_auth / host_root |
| `04_infer.cypher` | fire rules + MYCIN certainty factors |
| `05_report.cypher` | top 20, per compose stack, per component |
| `06_explain.cypher` | full trace for one CVE |
| `07_facts.cypher` | every derived fact with its reason |
| `tools/json2param.py` | json → cypher `:param` |
| `tests/` | fake stack + overrides + fake CVEs, asserts |

It uses its own labels (`:Component`, `:SmartRule`, `:SmartFinding`...) and `reset` only deletes those, the CVE graph is never touched.

### overrides.json

Some things just arent visible from inside docker:

| key | what | example |
|---|---|---|
| `internet_ports` | host ports ur ROUTER forwards to this box | `[80, 443]` |
| `exposure` | force a container's exposure | `{"shinyshoe-tor": "internet"}` (onion services reach out, no port is published) |
| `role` | force a role | `{"claude-wrapper": "mgmt"}` |
| `products` | force the NVD product keys, `[]` = "not in NVD, dont guess" | `{"shinyshoe-tor": ["torproject:tor"]}` (locally built image, no name to match) |
| `routes` | extra routes the extractor cant see | onion services if it couldnt read the torrc |
| `ignore` | containers to skip | `["some-test-container"]` |

The one in here has what the old hand-typed advisor knew about the real stack. **`internet_ports` is a guess (80, 443), check it against ur router.**

## how it maps to the course topics

### knowledge representation

The host becomes a graph, next to the CVE graph:

```
(:DockerHost)-[:HAS_IFACE]->(:HostIface {name:'wg0', addrs:['10.8.0.1'], kind:'vpn'})
(:ComposeStack {name:'nextcloud'})-[:HAS_SERVICE {service:'app'}]->(:Component {name:'nextcloud'})
(:Component)-[:ON_NET]->(:DockerNet)
(:Component)-[:PUBLISHES {host_ip:'0.0.0.0', host_port:8080}]->(:DockerHost)
(traefik:Component)-[:ROUTES_TO {router:'nextcloud@docker', mw_types:['forwardauth'], implicit:false}]->(nextcloud)
(:Component)-[:RUNS {how:'rule IR_nextcloud'}]->(:Product)<-[:AFFECTS]-(:CVE)
```

The docker engine, containerd and runc become components too (`kind:'runtime'`), so R8 (container escape) finally has something to fire on.

Three kinds of knowledge in `02_knowledge`:

- **image rules** (`:ImageRule`, 57 of them): `pattern` (regex on the image repo) → NVD `products` + `role`. e.g. `pgvector/pgvector` → `postgresql:postgresql`, db. An image rule with `products: []` means "i know this image, its not in NVD", which stops the guesser from doing something dumb (`dxflrs/garage` would otherwise be guessed as `phpbb:garage`, a phpBB plugin)
- **patch rules** (`:SmartRule`, 17): R1-R9, N1-N7 and P1, table in the inference section
- **attack stages**: ATT&CK techniques for initial access / escape (the dataset has no real tactics)

### inference, step 1 : deriving facts (03_derive)

Forward chaining from raw docker facts. Each derived fact keeps a `*_why`, so `./run.sh facts` can show the reasoning:

| fact | rules, first match wins |
|---|---|
| `repo` | `.Config.Image` minus registry, tag, digest, `library/`. A bare image id (like `e0eb7c480958`) falls back to its tags, then its digests (`redis@sha256:...` → `redis`) |
| `role` | overrides → is the traefik container → proxy → image rule → `app` |
| products | overrides → image rule → **guess**: `org/name` = `vendor:product`, then `name` alone (not for generic names like `server`, `app`, `hub`) |
| `exposure` | per published port: all interfaces + forwarded port = internet, all interfaces = lan, ip of a `wg*`/`tailscale*` iface = vpn, `127.0.0.1` = local, no ports = internal, `network_mode: host` = lan. Highest one wins |
| `reach` | exposure, raised by anything that `ROUTES_TO` it (up to 3 hops). A traefik route counts as its entrypoint's published port, not traefik's highest one: entrypoint `:8443` published on a port the router doesnt forward = lan. Unknown entrypoints fall back to traefik's exposure. Implicit traefik routers (exposedByDefault) to a db or dns server are skipped, traefik speaks http and that doesnt really reach postgres or coredns |
| `behind_auth` | every route into it has a forwardAuth / basicAuth middleware and it doesnt publish to the internet itself |
| `host_root` | docker.sock mounted, privileged, host pid, or cap_add SYS_ADMIN |
| `updated` | image build date (`docker image inspect .Created`) |

`./run.sh facts` on the test stack:

```
t-app   app [default]     test:app [override]   lan [port 8080/tcp on all interfaces]
        reach internet [via t-proxy (traefik app@docker)]   behind_auth yes [app@docker]
t-local app [default]     none [override]       local [port 5000/tcp on 127.0.0.1]
        reach internet [via t-tor (onion t-local:80)]
t-bareid  repo redis      db [image rule IR_redis (redis)]
```

### inference, step 2 : certainty factors (04_infer)

Forward chaining in 3 steps:

1. **candidates.** `Component -RUNS-> Product <-AFFECTS- CVE` makes one `:SmartFinding` per (component, cve)
2. **fire rules.** one query per rule, each one MERGEs a `(:SmartFinding)-[:SUPPORTED_BY]->(:SmartRule)` edge. So a fired rule is stored in the graph and u can query the reasoning like anything else
3. **combine.** MYCIN certainty factors, then build the one line `why`

Rules are `:SmartRule` nodes with a `cf` (certainty factor, -1..1), a `why` text and an `ord` (position in the why string). The IF part is the query in 04_infer. CVSS v3 is used first, v2 as fallback.

| rule | cf | IF | what it reads |
|---|---|---|---|
| R1_KEV | 0.8 | CVE is in CISA KEV | CISA KEV catalog, "known exploited beats everything" |
| R2_CRITICAL | 0.5 | CVSS >= 9 | FIRST CVSS v3.1 rating scale |
| R3_HIGH | 0.3 | CVSS 7-8.9 | same |
| R4_EXPOSED | 0.6 | attack vector NETWORK and component reach = internet | CVSS AV + the derived reach |
| R5_PREAUTH | 0.4 | network, no privileges, no user interaction | CVSS exploitability metrics |
| R6_INITIAL_ACCESS | 0.5 | technique in the Initial Access stage, OR R4 and R5 both fired | ATT&CK |
| R7_CROWN_JEWEL | 0.4 | role is proxy / idp / mgmt | derived role |
| R8_ESCAPE | 0.5 | component is the container runtime and the bug is an escape / privesc | Escape stage technique or the description |
| R9_HOST_ROOT | 0.3 | component is root on the host | derived host_root |
| N1_LOCAL_ONLY | -0.5 | attack vector LOCAL / PHYSICAL | CVSS AV |
| N2_BEHIND_SSO | -0.4 | pre-auth bug but every route to it has an auth middleware | derived behind_auth |
| N3_PROBABLY_PATCHED | -0.7 | CVE published 180+ days before the image was built (**premise**) | image build date |
| N4_DOS_ONLY | -0.3 | only availability impact | CVSS impact metrics |
| N5_LOW_SCORE | -0.5 | CVSS < 4 | CVSS rating scale |
| N6_INTERNAL_ONLY | -0.6 | only reachable from other containers / localhost | derived reach |
| N7_VPN_ONLY | -0.3 | only reachable over the vpn | derived reach |
| P1_GUESSED_PRODUCT | -0.5 | product was only guessed from the image name (**premise**) | how the product was matched |

R6 is the chaining one. Exploiting a public facing app is T1190, which the dataset doesnt have, so R6 also fires when R4 (exposed) and R5 (pre-auth) already fired. Its a rule built on top of other rules' conclusions. The "stages" are typed in by hand in 02_knowledge, cause the dataset has no real ATT&CK tactics (its "Tactic" nodes are technique ids like T1574).

Combining (MYCIN):

```
both positive : a + b(1 - a)
both negative : a + b(1 + a)
mixed         : (P + N) / (1 - min(|P|, |N|))
```

Premise rules (N3, P1) dont vote. They answer "does this CVE even apply to my install?" and scale EVERY evidence cf by `(1 + cf)`, so N3 = x0.3 and P1 = x0.5. An old critical KEV bug on an image built last week isnt deleted, its pushed way down (the graph has no version data, this date trick is the only way to guess). Final number = `f.cf`, the report sorts by it, `>= 0.7` counts as urgent.

What changed compared to the old hand-typed advisor:

| rule | cf | change |
|---|---|---|
| R8_ESCAPE | 0.5 | now fires: the runtime is a component. Also fixed the description regex, advisor's `.*(...).*` never matches multi-line descriptions (cypher's `.` doesnt cross `\n`), this one uses `(?s)` |
| R9_HOST_ROOT | 0.3 | was R9_DOCKER_SOCKET, now docker.sock OR privileged OR host pid OR SYS_ADMIN |
| N2_BEHIND_SSO | -0.4 | now fires: comes from the traefik middlewares instead of a hand-made edge |
| N3_PROBABLY_PATCHED | -0.7 premise | uses the image BUILD date instead of the pull date (closer to "what version is this") |
| N6_INTERNAL_ONLY | -0.6 | also covers `local` (127.0.0.1) |
| **P1_GUESSED_PRODUCT** | -0.5 premise | new: the CVE only reaches this component through a guessed product. Premise = scales everything by x0.5, the match itself is uncertain so the whole finding is |

### explanation

Three levels: `facts` (why the system believes something about a container), the one line `why` per finding, and `explain` with the matched product + HOW it was matched, the fired rules, reach with its route, and the cf math:

```
t-app  TEST-0003  matched_through ["test:app [override]"]
fired  R4_EXPOSED (0.6) R5_PREAUTH (0.4) R2_CRITICAL (0.5) R6_INITIAL_ACCESS (0.5) N2_BEHIND_SSO (-0.4)
reach  internet via t-proxy (traefik app@docker)
applies 1.0  cf_for 0.94  cf_against -0.4  cf 0.9
```

### testing

`./run.sh test` puts `tests/stack.json` (18 fake containers) through the REAL loader + derivation, with fake products/CVEs (`:SmartTest`). 48 asserts:

- 34 on derivation: every exposure case, reach through traefik (per entrypoint) and through onion, implicit db router skipped, behind_auth, roles from each source, repo normalization (incl. the bare image id), guessed products, garage NOT guessed, host_root, ignore list, compose grouping
- 12 cf cases worked out by hand (the 9 from advisor + guessed product, docker.sock, runtime escape)
- the full ranking order + the why string of #1

## known limits

- only run on one real stack so far (2026-11-12, results in the top-level README). Other stacks will probably have images without an image rule, check `./run.sh facts` and add image rules or overrides
- exposure only knows about ports the router forwards if u tell it (`internet_ports`). UPnP, ipv6 without NAT, cloudflare tunnels etc are invisible to it
- reach checks the entrypoint of a traefik route only when traefik is the first hop and publishes its ports. With `network_mode: host` or behind another router (tor → traefik → app) it uses the exposure of the first hop
- still no version matching, `image_version` is collected and shown but the rules dont use it (the dataset has no version ranges, the only place they live is the CVE description text, like "before 2.15.0")
- the kernel isnt a component (`linux:linux_kernel` has thousands of CVEs and would drown everything), but kernel bugs are the real container escapes
- `AFFECTS` was loaded by product name only, so same-named products of other vendors leak in
- the cf values are still judgment calls, tuned against the test ranking, not against real outcomes
