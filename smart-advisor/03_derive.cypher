// ============================================================
// 03_derive.cypher : raw docker facts -> the facts the patch rules need
// every derived fact gets a *_why next to it, ./run.sh facts prints them
//   1. repo      normalized image name
//   2. role      override > is traefik > image rule > 'app'
//   3. products  override > image rule > guess (vendor/name, then name)
//   4. updated   image build date
//   5. host_root docker.sock / privileged / host pid
//   6. exposure  from published ports + host interfaces + overrides
//   7. reach     exposure, raised by anything that routes to it (traefik: per entrypoint)
//   8. behind_auth  every route to it has an auth middleware
// needs $ovr (overrides.json)
// ============================================================

// ---- 1. repo --------------------------------------------------------------
// a bare image id (formbricks-redis style) has no name, fall back to tags / digests / compose
MATCH (x:Component)
WITH x, [i IN [x.image] + x.image_tags + [d IN x.image_digests | split(d, '@')[0]] + [x.compose_image]
         WHERE i IS NOT NULL AND i <> '' AND NOT toLower(i) =~ '(sha256:)?[0-9a-f]{12,64}'][0] AS img
WITH x, img, split(split(toLower(coalesce(img, '')), '@')[0], '/') AS parts
WITH x, img, parts[0..-1] + [split(parts[-1], ':')[0]] AS parts
WITH x, img, CASE WHEN size(parts) > 1 AND (parts[0] CONTAINS '.' OR parts[0] CONTAINS ':' OR parts[0] = 'localhost')
                  THEN tail(parts) ELSE parts END AS parts
WITH x, img, CASE WHEN size(parts) > 1 AND parts[0] = 'library' THEN tail(parts) ELSE parts END AS parts
SET x.repo = reduce(s = '', p IN parts | s + CASE WHEN s = '' THEN '' ELSE '/' END + p),
    x.repo_from = img;

// first matching image rule
MATCH (x:Component)
OPTIONAL MATCH (r:ImageRule) WHERE x.repo =~ r.pattern
WITH x, r ORDER BY r.ord
WITH x, head(collect(r)) AS r
SET x.image_rule = r.id;

// ---- 2. role ----------------------------------------------------------------
MATCH (x:Component)
OPTIONAL MATCH (r:ImageRule {id: x.image_rule})
WITH x, r, $ovr.role[x.name] AS o
SET x.role = CASE WHEN o IS NOT NULL THEN o
                  WHEN x.is_traefik THEN 'proxy'
                  WHEN r IS NOT NULL THEN r.role
                  ELSE 'app' END,
    x.role_why = CASE WHEN o IS NOT NULL THEN 'overrides.json'
                      WHEN x.is_traefik THEN 'its the traefik container'
                      WHEN r IS NOT NULL THEN 'image rule ' + r.id + ' (' + x.repo + ')'
                      ELSE 'default' END;

// ---- 3. products --------------------------------------------------------------
// 3a. override: the key list in overrides.json, [] = "not in NVD, dont guess"
MATCH (x:Component) WHERE $ovr.products[x.name] IS NOT NULL
SET x.product_from = 'override'
WITH x
UNWIND $ovr.products[x.name] AS k
MATCH (p:Product {key: k})
MERGE (x)-[:RUNS {how: 'override'}]->(p);

// 3b. image rule
MATCH (x:Component) WHERE x.product_from IS NULL AND x.image_rule IS NOT NULL
MATCH (r:ImageRule {id: x.image_rule})
SET x.product_from = 'rule ' + r.id
WITH x, r
UNWIND r.products AS k
MATCH (p:Product {key: k})
MERGE (x)-[:RUNS {how: 'rule ' + r.id}]->(p);

// 3c. guess: org/name = vendor/product first, then product name alone
//     (skipped for generic last parts like "server", "app", "web" ...)
//     guessed products make P1 fire, that halves every cf on them
MATCH (x:Component) WHERE x.product_from IS NULL AND x.repo <> ''
WITH x, split(x.repo, '/') AS parts
WITH x, parts[-1] AS name, CASE WHEN size(parts) > 1 THEN parts[-2] END AS org,
     ['server', 'app', 'web', 'api', 'core', 'backend', 'frontend', 'hub', 'cli', 'agent', 'worker',
      'base', 'proxy', 'db', 'database', 'cache', 'service', 'daemon', 'main', 'latest'] AS generic
OPTIONAL MATCH (p1:Product {vendor: org, name: replace(name, '-', '_')})
OPTIONAL MATCH (p2:Product {name: replace(name, '-', '_')}) WHERE NOT name IN generic
WITH x, name, p1, p2, COUNT { (p2)<-[:AFFECTS]-() } AS n2
WITH x, name, p1, p2 ORDER BY n2 DESC
WITH x, name, p1, head(collect(p2)) AS p2
WITH x, coalesce(p1, p2) AS p, CASE WHEN p1 IS NOT NULL THEN 'guess vendor+name' ELSE 'guess name' END AS how
WHERE p IS NOT NULL AND COUNT { (p)<-[:AFFECTS]-() } > 0
SET x.product_from = how
MERGE (x)-[:RUNS {how: how}]->(p);

MATCH (x:Component) WHERE x.product_from IS NULL
SET x.product_from = 'none';

// ---- 4. updated -----------------------------------------------------------
MATCH (x:Component) WHERE x.image_created IS NOT NULL
SET x.updated = date(left(x.image_created, 10));

// ---- 5. host_root ---------------------------------------------------------
MATCH (x:Component)
WITH x, [w IN [
    CASE WHEN any(m IN x.mounts WHERE m ENDS WITH 'docker.sock' OR m ENDS WITH 'podman.sock') THEN 'docker.sock mounted' END,
    CASE WHEN x.privileged THEN 'privileged' END,
    CASE WHEN x.pid_mode = 'host' THEN 'host pid namespace' END,
    CASE WHEN 'SYS_ADMIN' IN x.cap_add OR 'ALL' IN x.cap_add THEN 'cap_add SYS_ADMIN/ALL' END
  ] WHERE w IS NOT NULL] AS ws
SET x.host_root = size(ws) > 0,
    x.host_root_why = CASE WHEN size(ws) = 0 THEN null ELSE reduce(s = '', w IN ws | s + CASE WHEN s = '' THEN '' ELSE ', ' END + w) END;

// ---- 6. exposure ----------------------------------------------------------
// interface kind by name
MATCH (i:HostIface)
SET i.kind = CASE WHEN i.name =~ '(wg|tailscale|tun|tap|zt|nebula|ts).*' THEN 'vpn'
                  WHEN i.name =~ '(lo|docker|br-|veth|virbr|cni|flannel).*' THEN 'ignore'
                  ELSE 'lan' END;

// one level per published port, the component gets the highest one
//   all interfaces (0.0.0.0 / :: / empty) -> lan, or internet if the port is in overrides.internet_ports
//   ip of a vpn interface                 -> vpn
//   127.0.0.1 / ::1                       -> local
//   ip of a lan interface                 -> lan (internet if forwarded)
// network_mode host -> lan (it listens on the host directly, ports arent listed)
MATCH (:Component)-[p:PUBLISHES]->(h:DockerHost)
OPTIONAL MATCH (h)-[:HAS_IFACE]->(i:HostIface) WHERE p.host_ip IN i.addrs
WITH p, collect(i.kind) AS kinds, coalesce($ovr.internet_ports, []) AS fwd
SET p.level = CASE
       WHEN p.host_ip IN ['', '0.0.0.0', '::'] AND p.host_port IN fwd THEN 'internet'
       WHEN p.host_ip IN ['', '0.0.0.0', '::'] THEN 'lan'
       WHEN p.host_ip IN ['127.0.0.1', '::1'] THEN 'local'
       WHEN 'vpn' IN kinds THEN 'vpn'
       WHEN p.host_port IN fwd THEN 'internet'
       ELSE 'lan' END;

MATCH (x:Component)
OPTIONAL MATCH (x)-[p:PUBLISHES]->(:DockerHost)
WITH x, p, p.level AS lvl
WITH x, collect(CASE WHEN lvl IS NOT NULL THEN {lvl: lvl, why: 'port ' + toString(p.host_port) + '/' + p.proto + ' on '
         + CASE WHEN p.host_ip IN ['', '0.0.0.0', '::'] THEN 'all interfaces' ELSE p.host_ip END
         + CASE lvl WHEN 'internet' THEN ' (forwarded, overrides.internet_ports)' ELSE '' END} END) AS ports
WITH x, ports + CASE WHEN x.network_mode = 'host' THEN [{lvl: 'lan', why: 'network_mode host'}] ELSE [] END AS ports,
     {internet: 4, lan: 3, vpn: 2, local: 1, internal: 0} AS rank
WITH x, rank, reduce(best = {lvl: 'internal', why: 'no published ports'}, c IN ports |
                     CASE WHEN rank[c.lvl] > rank[best.lvl] THEN c ELSE best END) AS best
WITH x, best, $ovr.exposure[x.name] AS o
SET x.exposure = CASE WHEN x.kind = 'runtime' THEN 'host' WHEN o IS NOT NULL THEN o ELSE best.lvl END,
    x.exposure_why = CASE WHEN x.kind = 'runtime' THEN 'container runtime, not a network service'
                          WHEN o IS NOT NULL THEN 'overrides.json'
                          ELSE best.why END;

// ---- 7. reach -------------------------------------------------------------
// 7a. a traefik router is only as exposed as the entrypoints its on: entrypoint -> container port
//     -> published port -> that port's level (highest wins, not published = internal)
//     no level (= use traefik's own exposure) if the entrypoints are unknown, traefik publishes
//     nothing (host network), or its exposure comes from overrides.json
MATCH (tr:Component)-[r:ROUTES_TO {via: 'traefik'}]->(:Component)
WHERE r.ep_ports IS NOT NULL AND $ovr.exposure[tr.name] IS NULL
  AND EXISTS { (tr)-[:PUBLISHES]->(:DockerHost) }
OPTIONAL MATCH (tr)-[p:PUBLISHES]->(:DockerHost)
WHERE toString(p.container_port) + '/' + p.proto IN r.ep_ports
WITH r, collect(p.level) AS lvls
SET r.level = coalesce(head([l IN ['internet', 'lan', 'vpn', 'local'] WHERE l IN lvls]), 'internal');

// 7b. start at exposure, then anything routed to (up to 3 hops) gets the level of the route's first hop
// if thats higher (a later traefik hop, like tor -> traefik -> app, isnt narrowed by entrypoint)
// implicit traefik routers (exposedByDefault) to a db or dns server are skipped, traefik speaks
// http and postgres/redis/coredns behind a Host() rule isnt really reachable that way
MATCH (x:Component) SET x.reach = x.exposure, x.reach_why = null;

MATCH path = (s:Component)-[:ROUTES_TO*1..3]->(t:Component)
WHERE NOT any(r IN relationships(path) WHERE r.implicit AND endNode(r).role IN ['db', 'dns'])
WITH t, path, coalesce(head(relationships(path)).level, s.exposure) AS lvl,
     {internet: 4, lan: 3, vpn: 2, local: 1, internal: 0, host: 0} AS rank
WITH t, rank, lvl, path ORDER BY rank[lvl] DESC, length(path)
WITH t, rank, head(collect({lvl: lvl, path: path})) AS best
WHERE rank[best.lvl] > rank[t.exposure]
SET t.reach = best.lvl,
    t.reach_why = 'via ' + reduce(acc = '', r IN relationships(best.path) |
                    acc + CASE WHEN acc = '' THEN '' ELSE ' -> ' END
                    + startNode(r).name + ' (' + r.via + CASE WHEN r.router IS NOT NULL AND r.router <> '' THEN ' ' + r.router ELSE '' END + ')');

// ---- 8. behind_auth ---------------------------------------------------------
// every route into it uses an auth middleware AND it doesnt publish to the internet itself
MATCH (x:Component)
OPTIONAL MATCH (:Component)-[r:ROUTES_TO]->(x)
WITH x, collect(r) AS rs
WITH x, rs, [r IN rs WHERE any(t IN coalesce(r.mw_types, []) WHERE t IN ['forwardauth', 'basicauth', 'digestauth'])] AS authed
SET x.behind_auth = size(rs) > 0 AND size(authed) = size(rs) AND x.exposure <> 'internet',
    x.auth_why = CASE WHEN size(rs) > 0 AND size(authed) = size(rs) AND x.exposure <> 'internet'
                      THEN reduce(s = '', r IN authed | s + CASE WHEN s = '' THEN '' ELSE ', ' END + coalesce(r.router, '?'))
                      END;

MATCH (x:Component)
RETURN x.reach AS reach, count(*) AS components ORDER BY reach;
