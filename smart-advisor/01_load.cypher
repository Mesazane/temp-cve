// ============================================================
// 01_load.cypher : stack.json -> graph, as-is, no reasoning yet
// needs $stack (stack.json) and $ovr (overrides.json), run.sh sets them with tools/json2param.py
//
//   (:DockerHost)-[:HAS_IFACE]->(:HostIface {name, addrs})
//   (:ComposeStack)-[:HAS_SERVICE {service}]->(:Component {kind:'container'})
//   (:Component)-[:ON_NET]->(:DockerNet)
//   (:Component)-[:PUBLISHES {host_ip, host_port, container_port, proto}]->(:DockerHost)
//   (traefik:Component)-[:ROUTES_TO {via:'traefik', router, rule, middlewares, mw_types, implicit, ep_ports}]->(:Component)
//   (tor:Component)-[:ROUTES_TO {via:'onion'}]->(:Component)
//   (:Component {kind:'runtime'})  docker engine / containerd / runc, from host.docker
// ============================================================

// ---- host + interfaces ---------------------------------------------
CREATE (h:DockerHost {name: coalesce($stack.host.hostname, 'docker-host'),
                      os: $stack.host.os, kernel: $stack.host.kernel,
                      collected_at: $stack.collected_at, schema: $stack.schema});

UNWIND coalesce($stack.host.interfaces, []) AS i
MATCH (h:DockerHost)
CREATE (h)-[:HAS_IFACE]->(:HostIface {name: i.name, addrs: coalesce(i.addrs, [])});

UNWIND coalesce($stack.networks, []) AS n
MERGE (x:DockerNet {name: n.name})
SET x.driver = n.driver, x.internal = coalesce(n.internal, false);

// ---- containers -----------------------------------------------------
UNWIND coalesce($stack.containers, []) AS c
WITH c WHERE NOT c.name IN coalesce($ovr.ignore, [])
CREATE (:Component {
  name: c.name, kind: 'container',
  project: c.project, service: c.service, state: c.state,
  image: c.image, image_id: c.image_id, compose_image: c.compose_image,
  image_tags: coalesce(c.image_tags, []), image_digests: coalesce(c.image_digests, []),
  image_created: c.image_created, created: c.created,
  version: c.image_version, version_source: c.image_version_source,
  network_mode: coalesce(c.network_mode, ''),
  mounts: [m IN coalesce(c.mounts, []) | coalesce(m.source, '')],
  privileged: coalesce(c.privileged, false),
  cap_add: coalesce(c.cap_add, []),
  pid_mode: coalesce(c.pid_mode, '')
});

UNWIND coalesce($stack.containers, []) AS c
MATCH (x:Component {name: c.name})
WITH c, x WHERE c.project IS NOT NULL
MERGE (s:ComposeStack {name: c.project})
CREATE (s)-[:HAS_SERVICE {service: coalesce(c.service, c.name)}]->(x);

UNWIND coalesce($stack.containers, []) AS c
MATCH (x:Component {name: c.name})
UNWIND coalesce(c.networks, []) AS net
MERGE (n:DockerNet {name: net})
CREATE (x)-[:ON_NET]->(n);

UNWIND coalesce($stack.containers, []) AS c
MATCH (x:Component {name: c.name}), (h:DockerHost)
UNWIND coalesce(c.ports, []) AS p
CREATE (x)-[:PUBLISHES {host_ip: coalesce(p.host_ip, ''), host_port: p.host_port,
                        container_port: p.container_port, proto: coalesce(p.proto, 'tcp')}]->(h);

// ---- runtime (so R8 has something to fire on) ------------------------
// image is a fake repo name, the image rules in 02_knowledge map it to products
WITH $stack.host.docker AS d WHERE d IS NOT NULL
UNWIND [['docker-engine', 'runtime/docker',     d.engine],
        ['containerd',    'runtime/containerd', d.containerd],
        ['runc',          'runtime/runc',       d.runc]] AS r
WITH d, r WHERE r[2] IS NOT NULL AND NOT r[0] IN coalesce($ovr.ignore, [])
CREATE (:Component {name: r[0], kind: 'runtime', image: r[1], version: r[2],
                    image_created: d.build_time, network_mode: '', mounts: [],
                    privileged: false, cap_add: [], pid_mode: '',
                    image_tags: [], image_digests: []});

// ---- traefik routers ---------------------------------------------------
// middleware names show up with or without "@provider", compare without it
// ep_ports = the CONTAINER ports traefik listens on for this router, like ['443/tcp']
//   (address is "[host]:port[/proto]"). null if any entrypoint is unknown, 03_derive then
//   falls back to traefik's own exposure
WITH $stack.traefik AS t WHERE t IS NOT NULL
MATCH (tr:Component {name: t.container})
SET tr.is_traefik = true, tr.exposed_by_default = t.exposed_by_default
WITH t, tr
UNWIND coalesce(t.routers, []) AS r
MATCH (target:Component {name: r.target_container})
WITH t, tr, r, target WHERE target <> tr AND coalesce(r.status, 'enabled') = 'enabled'
WITH tr, r, target,
     [m IN coalesce(t.middlewares, [])
      WHERE split(m.name, '@')[0] IN [x IN coalesce(r.middlewares, []) | split(x, '@')[0]]
      | toLower(coalesce(m.type, ''))] AS mw_types,
     [n IN coalesce(r.entrypoints, []) |
      head([e IN coalesce(t.entrypoints, []) WHERE e.name = n AND e.address IS NOT NULL | e.address])] AS addrs
WITH tr, r, target, mw_types,
     CASE WHEN size(addrs) > 0 AND all(a IN addrs WHERE a IS NOT NULL)
          THEN [a IN addrs | split(split(a, '/')[0], ':')[-1] + '/' + coalesce(split(a, '/')[1], 'tcp')]
     END AS ep_ports
CREATE (tr)-[:ROUTES_TO {via: 'traefik', router: r.name, rule: coalesce(r.rule, ''),
                         entrypoints: coalesce(r.entrypoints, []),
                         middlewares: coalesce(r.middlewares, []), mw_types: mw_types,
                         implicit: coalesce(r.implicit, false), ep_ports: ep_ports}]->(target);

// ---- onion services + hand-written routes ----------------------------
UNWIND coalesce($stack.onion_services, []) AS o
MATCH (a:Component {name: o.tor_container}), (b:Component {name: o.target_container})
MERGE (a)-[r:ROUTES_TO {via: 'onion'}]->(b)
SET r.router = coalesce(o.target, ''), r.implicit = false, r.mw_types = [];

UNWIND coalesce($ovr.routes, []) AS o
MATCH (a:Component {name: o.from}), (b:Component {name: o.to})
MERGE (a)-[r:ROUTES_TO {via: coalesce(o.via, 'override')}]->(b)
SET r.router = 'overrides.json', r.implicit = false, r.mw_types = coalesce(r.mw_types, []);

MATCH (x:Component)
RETURN x.kind AS kind, count(*) AS loaded ORDER BY kind;
