# final project : expert systems on a CVE knowledge graph

## how to run it (step by step)

When i say "this machine" im talking about the one with this repo + neo4j on it, "the docker host" is the server whose containers u want to check. They can be the same box, but for me they arent.

What u need:

- this machine: docker (with compose), python3, ~7G RAM
- the docker host: python3, the `docker` CLI (ur user in the `docker` group, or use sudo) and `ip`. Nothing to pip install, the extractor is stdlib only

### 1. set the neo4j password

```
cp .env.example .env
openssl rand -hex 32          # paste the output after NEO4J_PASSWORD= in .env
```

### 2. start neo4j

```
docker compose up -d neo4j
docker logs -f cve-neo4j      # wait for "Started.", then ctrl+c
```

The browser is on http://localhost:7474 (user `neo4j`, password from `.env`). Its only published on localhost, so from another machine use a tunnel: `ssh -L 7474:localhost:7474 -L 7687:localhost:7687 me@thismachine`.

### 3. load the CVE graph (first time only)

The data lives in the `neo4j-data` docker volume after this, so u only do it once (or after `docker compose down -v`).

The dataset JSON has to be in `cve-kgrag/knowledge_graph/`. Its NOT in git (1.3G, see `.gitignore`), so copy it there first.

```
docker compose --profile load run --rm loader
```

It takes a while, the CVE file alone is 600MB. To check it worked, run `MATCH (c:CVE) RETURN count(c)` in the browser, it should say 327574.

### 4. run the extractor ON the docker host

Copy the extractor folder over and run it there (NOT on this machine, unless this machine is the docker host):

```
sh run.sh                     # writes stack.json
```

Read the warnings it prints, they say what came out null (traefik API not reachable, torrc not readable, routers without a target...). If the extractor fails or finds 0 containers, `run.sh` exits with an error and keeps the old `stack.json`.

It only reads, it never starts/stops/execs anything, and it doesnt put env vars or passwords in the file (rules in `cve-kgrag-extractor/EXTRACTOR_PROMPT.md`).

### 5. copy stack.json into smart-advisor/

Back on this machine:

```
scp me@dockerhost:cve-kgrag-extractor/stack.json smart-advisor/stack.json
```

Quick sanity check, the container count should match `docker ps` on the host:

```
python3 -c "import json; print(len(json.load(open('smart-advisor/stack.json'))['containers']))"
```

### 6. check overrides.json

`smart-advisor/overrides.json` holds the stuff docker CANT see. The one to look at is `internet_ports`, the ports ur ROUTER forwards to the docker host (its `[80, 443]` right now, which is a guess). Wrong ports here = wrong exposure for everything. The other keys are explained in `smart-advisor/README.md`.

### 7. run smart-advisor

```
cd smart-advisor
./run.sh test                 # optional: 48 asserts on a fake stack (wipes the last real run, so do it BEFORE)
./run.sh                      # load stack.json + derive + infer + print the report
./run.sh facts                # what it figured out about every container and why, check this first
./run.sh explain CVE-2025-64529
```

If `facts` shows a container with the wrong product or role, add an override (or an image rule in `02_knowledge.cypher`) and `./run.sh` again. Re-running is fine, it resets its own nodes first and leaves the CVE graph alone.

## what this is

A patch advisor for my home docker server, built as an expert system on top of a neo4j graph with ~327k CVEs in it. It reads what actually runs on the host, works out facts like "this container is reachable from the internet through traefik" with rules, then ranks every CVE that hits the stack with MYCIN certainty factors. So the top of the list is "patch this first", and every row says why.

Everything that reasons is pure cypher (no APOC, no python ML stuff). Python is only used to load the data and to pull facts off the docker host.

The rule tables, the cf math, tests and known limits are in `smart-advisor/README.md`. This one is the map.

## whats in here

```
final-project/
├── docker-compose.yml        neo4j + a one-shot loader container
├── .env                      NEO4J_PASSWORD (not in git, keep it that way)
├── neo4j-loader/             my rewrite of the dataset's loader (the one that actually works)
├── cve-kgrag/                the dataset (JSON knowledge graph, ~1.3GB, not in git) + its original scripts
├── cve-kgrag-extractor/      extract_stack.py, runs on the docker host and writes stack.json
└── smart-advisor/            the expert system: stack.json → graph → derived facts → ranked CVEs
```

## the data (cve-kgrag)

A prebuilt knowledge graph from the CVE-KGRAG project, built 2026-04-21 from NVD:

| node      | count   |     | relationship               | count     |
| --------- | ------- | --- | -------------------------- | --------- |
| CVE       | 327,574 |     | CVE → Product (`AFFECTS`)  | 1,423,687 |
| Product   | 170,231 |     | CVE → CAPEC                | 2,500,380 |
| Vendor    | 36,305  |     | CVE → Technique            | 693,501   |
| CWE       | 768     |     | CVE → CWE (`HAS_WEAKNESS`) | 300,727   |
| CAPEC     | 443     |     | CVE → Tactic               | 246,397   |
| Technique | 174     |     | Product → Vendor           | 170,229   |
| Tactic    | 37      |     |                            |           |

1,576 of the CVEs are in CISA KEV (`c.is_in_kev`), which is the closest thing to ground truth here ("this one really got exploited"). The strongest rule (R1, cf 0.8) fires on it.

Some quirks of the dataset that shape what the rules can and cant do:

- no version data at all. `product_version_relationships.json` is literally `[]` and `Product.versions` is `["*"]`. So "affects postgres" means every postgres ever
- `cve_product_relationships.json` has no vendor, only a product name, so `AFFECTS` links a CVE to EVERY product with that name. Same-named products from other vendors leak in
- the "Tactic" nodes are actually technique ids (T1574...), theres no real ATT&CK tactic (TA00xx) anywhere. Anything that needs tactics types them in by hand
- CWE nodes have no names, just "Common Weakness Enumeration CWE-307"

`cve-kgrag/scripts/` are the dataset's own scripts. Only `load_neo4j.py` is related to this project and it doesnt match its own data (nested cvss maps neo4j cant store, wrong field names), so `neo4j-loader/load_neo4j.py` is a rewrite. It streams the 600MB CVE file with `ijson` and uses MERGE everywhere, so re-running is safe. The qdrant / bm25 / fkie scripts are for the RAG side of the original project and arent used here.

The neo4j container is named `cve-neo4j` and `smart-advisor/run.sh` talks to it through `docker exec ... cypher-shell`, so nothing else needs to be installed on this machine except python3 (for the tiny json → cypher tool). neo4j is capped at 1G heap + 1G pagecache on purpose, the machine only has 7G.

## how smart-advisor works

The first version (advisor, removed now) had the whole stack typed into a cypher file by hand: 30 containers, who traefik routes to, who mounts docker.sock, whats only on the vpn. It went stale the moment the stack changed, and two rules (R8 container escape, N2 behind SSO) never fired cause the hand-typed facts didnt have what they needed. smart-advisor reads the stack instead:

```
docker host                          this machine
-----------                          ------------
extract_stack.py  ──► stack.json ──► 01_load      raw docker facts → graph
(read only,                          02_knowledge 57 image rules, 17 patch rules
 stdlib python,                      03_derive    role, products, exposure, reach,
 no secrets)                                      behind_auth, host_root (each with a *_why)
           overrides.json ─────────► 04_infer     17 rules, MYCIN certainty factors
       (what docker cant know,       05_report / 06_explain / 07_facts
        like router port forwards)
```

Derivation is forward chaining too. Exposure comes from published ports and which interface they bind to (all interfaces + a forwarded port = internet, a `wg*` ip = vpn, `127.0.0.1` = local...), reach goes up through traefik routes (only as far as the published port behind the router's entrypoint) and onion services, behind_auth comes from traefik forwardAuth/basicAuth middlewares. The docker engine, containerd and runc become components, so R8 finally fires, and N2 works off real middlewares. A new premise rule P1 pushes down findings where the product was only guessed from the image name.

Then the ranking. Evidence rules vote (positives `a + b(1 - a)`, negatives `a + b(1 + a)`, mixed `(P + N) / (1 - min(|P|,|N|))`), premise rules dont vote and instead scale everything by `(1 + cf)` ("does this CVE even apply to my install?"). The full rule table and the math are in `smart-advisor/README.md`.

`./run.sh facts` is the thing to check first, it prints every derived fact about every container and the reason for it.

## the extractor

`extract_stack.py` runs ON the docker host (not this machine). Its written from the prompt in `cve-kgrag-extractor/EXTRACTOR_PROMPT.md`, which was handed to a Claude agent on the host. The rules it follows:

- READ ONLY, never starts/stops/execs anything. The only network call is GET on the traefik API
- no container env vars (only `*VERSION` vars from the IMAGE config), no traefik auth hashes, no file contents except `HiddenServicePort` lines from a torrc
- if it cant tell, it writes `null` and warns on stderr, it never guesses

Output is schema `smart-advisor.stack/1`, fields documented in `EXTRACTOR_PROMPT.md`. The `stack.json` in `smart-advisor/` is the real one from 2026-11-12: 31 containers, traefik read through the API, 2 onion services. To refresh it, steps 4 to 7 at the top.

## results so far

Last real run is from 2026-11-12: 1,442 findings over 23 of the 34 components (31 containers + docker engine, containerd, runc), 3 of them urgent (cf >= 0.7).

Interesting bit: it doesnt agree with the old hand-typed advisor on the top 3 (that one had 1,394 findings, also 3 urgent). advisor's #1 was `formbricks-redis` / CVE-2022-0543 at 0.85 (KEV, critical). smart-advisor puts `formbricks-spicedb-1` on top (CVE-2025-64529 and CVE-2025-65111, both 0.88, "internet-facing, no auth, no click, initial access") and then `affine` / CVE-2026-21853 at 0.72. Both of those say "internet-facing", so my guess is the derived reach found routes the hand-typed facts didnt have. Could also be traefik's exposedByDefault getting over-counted. That run was from before smart-advisor checked which entrypoint a router is on, so it needs a re-run. I havent checked which one yet, `./run.sh explain CVE-2025-64529` and `./run.sh facts` are where to start.

## limits

The full list is in `smart-advisor/README.md`, the big ones:

- `AFFECTS` by product name only (see the data section), so CVEs from same-named products of other vendors show up
- no structured version data. N3 (image build date vs CVE publish date) is the only thing pushing old CVEs down
- KEV only means "exploited AND CISA noticed". A CVE not in KEV might still be exploited somewhere
- all the cf values are judgment calls, tuned against hand-made test cases, not against real outcomes
