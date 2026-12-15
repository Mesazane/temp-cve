// ============================================================
// 07_facts.cypher : what the system THINKS the stack is, with the reason for each fact
// check this before trusting the ranking, if a role/product/exposure is wrong fix it in
// overrides.json (or add an image rule in 02_knowledge)
// ============================================================

MATCH (h:DockerHost)
OPTIONAL MATCH (h)-[:HAS_IFACE]->(i:HostIface) WHERE i.kind <> 'ignore'
RETURN h.name AS host, h.collected_at AS collected_at,
       collect(i.name + ' ' + i.kind + ' ' + reduce(a = '', x IN i.addrs | a + CASE WHEN a = '' THEN '' ELSE ',' END + x)) AS interfaces;

MATCH (x:Component)
OPTIONAL MATCH (s:ComposeStack)-[:HAS_SERVICE]->(x)
OPTIONAL MATCH (x)-[r:RUNS]->(p:Product)
WITH x, s, collect(p.key) AS products
RETURN coalesce(s.name, '-') AS stack, x.name AS component, x.repo AS repo,
       x.role + ' [' + x.role_why + ']' AS role,
       CASE WHEN size(products) = 0 THEN 'none [' + x.product_from + ']' ELSE reduce(a = '', k IN products | a + CASE WHEN a = '' THEN '' ELSE ', ' END + k) + ' [' + x.product_from + ']' END AS products,
       x.exposure + ' [' + x.exposure_why + ']' AS exposure,
       x.reach + CASE WHEN x.reach_why IS NULL THEN '' ELSE ' [' + x.reach_why + ']' END AS reach,
       CASE WHEN x.host_root THEN x.host_root_why ELSE '' END AS host_root,
       CASE WHEN x.behind_auth THEN 'yes [' + x.auth_why + ']' ELSE '' END AS behind_auth,
       toString(x.updated) AS built
ORDER BY stack, component;

MATCH (a:Component)-[r:ROUTES_TO]->(b:Component)
RETURN a.name AS from, b.name AS to, r.via AS via, r.router AS router, r.rule AS rule,
       r.entrypoints AS entrypoints, coalesce(r.level, a.exposure) AS route_level,
       r.middlewares AS middlewares, r.implicit AS implicit
ORDER BY from, to;
