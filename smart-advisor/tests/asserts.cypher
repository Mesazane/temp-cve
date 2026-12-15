// ============================================================
// asserts : part 1 checks the DERIVED facts (loader + 03_derive), part 2 the cf math
// expected cfs worked out by hand from the CFs in 02_knowledge.cypher
// if u change a rule's cf, recompute these (formula is in 04_infer.cypher)
// ============================================================

// ---- part 1 : derivation -------------------------------------------
UNWIND [
  {test:'exposure: 443 on all ifaces + forwarded = internet', n:'t-proxy',    k:'exposure',    want:'internet'},
  {test:'exposure: 8080 on all ifaces, not forwarded = lan',  n:'t-app',      k:'exposure',    want:'lan'},
  {test:'exposure: bound to the wg0 ip = vpn',                n:'t-vpn',      k:'exposure',    want:'vpn'},
  {test:'exposure: 127.0.0.1 = local',                        n:'t-local',    k:'exposure',    want:'local'},
  {test:'exposure: no ports = internal',                      n:'t-internal', k:'exposure',    want:'internal'},
  {test:'exposure: network_mode host = lan',                  n:'t-hostnet',  k:'exposure',    want:'lan'},
  {test:'exposure: overrides.json wins',                      n:'t-tor',      k:'exposure',    want:'internet'},
  {test:'exposure: runtime = host',                           n:'docker-engine', k:'exposure', want:'host'},
  {test:'reach: lan app routed by internet traefik',          n:'t-app',      k:'reach',       want:'internet'},
  {test:'reach: localhost site behind an onion service',      n:'t-local',    k:'reach',       want:'internet'},
  {test:'reach: implicit router to a db is ignored',          n:'t-internal', k:'reach',       want:'internal'},
  {test:'reach: router on a lan-only entrypoint = lan',       n:'t-ep-lan',   k:'reach',       want:'lan'},
  {test:'reach: highest of several entrypoints wins',         n:'t-ep-mix',   k:'reach',       want:'internet'},
  {test:'reach: entrypoint port not published = internal',    n:'t-ep-none',  k:'reach',       want:'internal'},
  {test:'reach: unknown entrypoint = traefik exposure',       n:'t-ep-unknown', k:'reach',     want:'internet'},
  {test:'behind_auth: only route has forwardAuth',            n:'t-app',      k:'behind_auth', want:true},
  {test:'behind_auth: no routes = false',                     n:'t-lan',      k:'behind_auth', want:false},
  {test:'role: traefik container = proxy',                    n:'t-proxy',    k:'role',        want:'proxy'},
  {test:'role: image rule authelia = idp',                    n:'t-idp',      k:'role',        want:'idp'},
  {test:'role: image rule postgres = db',                     n:'t-internal', k:'role',        want:'db'},
  {test:'role: overrides.json wins',                          n:'t-hostnet',  k:'role',        want:'mgmt'},
  {test:'role: unknown image = app',                          n:'t-lan',      k:'role',        want:'app'},
  {test:'role: runtime',                                      n:'docker-engine', k:'role',     want:'runtime'},
  {test:'repo: registry + tag stripped',                      n:'t-app',      k:'repo',        want:'example/app'},
  {test:'repo: bare image id falls back to the digest repo',  n:'t-bareid',   k:'repo',        want:'redis'},
  {test:'role: bare image id still gets the redis rule',      n:'t-bareid',   k:'role',        want:'db'},
  {test:'products: guessed from vendor/name',                 n:'t-guess',    k:'product_from', want:'guess vendor+name'},
  {test:'products: image rule with [] = no guess',            n:'t-garage',   k:'product_from', want:'rule IR_garage'},
  {test:'host_root: docker.sock mounted',                     n:'t-sock',     k:'host_root',   want:true},
  {test:'host_root: nothing mounted',                         n:'t-app',      k:'host_root',   want:false},
  {test:'updated: image build date',                          n:'t-proxy',    k:'updated',     want:date('2026-01-01')}
] AS t
OPTIONAL MATCH (x:Component {name: t.n})
RETURN t.test AS test, CASE WHEN x IS NOT NULL AND x[t.k] = t.want THEN 'PASS' ELSE 'FAIL' END AS result,
       toString(x[t.k]) AS got;

MATCH (x:Component) WHERE x.name IN ['t-ignored', 'runc']
WITH count(x) AS n
RETURN 'ignore: overrides.ignore drops containers + runtime parts' AS test,
       CASE n WHEN 0 THEN 'PASS' ELSE 'FAIL' END AS result, n AS got;

OPTIONAL MATCH (x:Component {name:'t-garage'})-[:RUNS]->(p)
WITH count(p) AS n
RETURN 'products: garage NOT guessed as phpbb:garage' AS test,
       CASE n WHEN 0 THEN 'PASS' ELSE 'FAIL' END AS result, n AS got;

MATCH (s:ComposeStack {name:'apps'})-[:HAS_SERVICE]->(x)
WITH collect(x.name) AS got
RETURN 'compose: apps stack has its 5 services' AS test,
       CASE WHEN size(got) = 5 THEN 'PASS' ELSE 'FAIL' END AS result, got;

// ---- part 2 : cf math ----------------------------------------------
// TEST-0001  R4 R5 R2 R1 R6 R7              P = 1-(.4*.6*.5*.2*.5*.6)      = 0.9928
// TEST-0002  R7 | N1, premise N3 (x0.3)     P=.12 N=-.15 -> -.03/.88       = -0.0341
// TEST-0003  R4 R5 R2 R6 | N2               P=.94 N=-.4  -> .54/.6         = 0.9
// TEST-0004  R5 R2                          P = 1-(.6*.5)                  = 0.7
// TEST-0005  R5 R3 | N4                     P=.58 N=-.3  -> .28/.7         = 0.4
// TEST-0006  same rules as 0001, N3 (x0.3)  P = 1-(.82*.88*.85*.76*.85*.88) = 0.6513
// TEST-0007  R5 | N5                        (.4-.5)/(1-.4)                 = -0.1667
// TEST-0008  R5 R2 | N6                     P=.7 N=-.6 -> .1/.4            = 0.25
// TEST-0009  R5 R2 | N7                     P=.7 N=-.3 -> .4/.7            = 0.5714
// TEST-0010  R5 R3, premise P1 (x0.5)       P = 1-(.8*.85)                 = 0.32
// TEST-0011  R5 R2 R9 | N6                  P = 1-(.6*.5*.7)=.79 -> .19/.4 = 0.475
// TEST-0012  R3 R8 | N1                     P = 1-(.7*.5)=.65    -> .15/.5 = 0.3
UNWIND [
  {cve:'TEST-0001', cf: 0.9928, rules:['R1_KEV','R2_CRITICAL','R4_EXPOSED','R5_PREAUTH','R6_INITIAL_ACCESS','R7_CROWN_JEWEL']},
  {cve:'TEST-0002', cf:-0.0341, rules:['N1_LOCAL_ONLY','N3_PROBABLY_PATCHED','R7_CROWN_JEWEL']},
  {cve:'TEST-0003', cf: 0.9,    rules:['N2_BEHIND_SSO','R2_CRITICAL','R4_EXPOSED','R5_PREAUTH','R6_INITIAL_ACCESS']},
  {cve:'TEST-0004', cf: 0.7,    rules:['R2_CRITICAL','R5_PREAUTH']},
  {cve:'TEST-0005', cf: 0.4,    rules:['N4_DOS_ONLY','R3_HIGH','R5_PREAUTH']},
  {cve:'TEST-0006', cf: 0.6513, rules:['N3_PROBABLY_PATCHED','R1_KEV','R2_CRITICAL','R4_EXPOSED','R5_PREAUTH','R6_INITIAL_ACCESS','R7_CROWN_JEWEL']},
  {cve:'TEST-0007', cf:-0.1667, rules:['N5_LOW_SCORE','R5_PREAUTH']},
  {cve:'TEST-0008', cf: 0.25,   rules:['N6_INTERNAL_ONLY','R2_CRITICAL','R5_PREAUTH']},
  {cve:'TEST-0009', cf: 0.5714, rules:['N7_VPN_ONLY','R2_CRITICAL','R5_PREAUTH']},
  {cve:'TEST-0010', cf: 0.32,   rules:['P1_GUESSED_PRODUCT','R3_HIGH','R5_PREAUTH']},
  {cve:'TEST-0011', cf: 0.475,  rules:['N6_INTERNAL_ONLY','R2_CRITICAL','R5_PREAUTH','R9_HOST_ROOT']},
  {cve:'TEST-0012', cf: 0.3,    rules:['N1_LOCAL_ONLY','R3_HIGH','R8_ESCAPE']}
] AS e
OPTIONAL MATCH (f:SmartFinding {cve: e.cve})
OPTIONAL MATCH (f)-[:SUPPORTED_BY]->(r:SmartRule)
WITH e, f, r ORDER BY r.id
WITH e, f, collect(r.id) AS got
RETURN e.cve AS test,
       CASE WHEN f IS NOT NULL AND abs(f.cf - e.cf) < 0.001 AND got = e.rules
            THEN 'PASS' ELSE 'FAIL' END AS result,
       e.cf AS want_cf, round(f.cf, 4) AS got_cf, e.rules AS want_rules, got AS got_rules;

// ranking order
MATCH (f:SmartFinding) WHERE f.cve STARTS WITH 'TEST-'
WITH f ORDER BY f.cf DESC
WITH collect(f.cve) AS order
RETURN 'ranking' AS test,
       CASE WHEN order = ['TEST-0001','TEST-0003','TEST-0004','TEST-0006','TEST-0009','TEST-0011',
                          'TEST-0005','TEST-0010','TEST-0012','TEST-0008','TEST-0002','TEST-0007']
            THEN 'PASS' ELSE 'FAIL' END AS result, order AS got;

// why string for #1 reads like the spec
MATCH (f:SmartFinding {cve:'TEST-0001'})
RETURN 'why chain' AS test,
       CASE WHEN f.why STARTS WITH 'affects t-proxy → internet-facing'
             AND f.why CONTAINS 'in KEV → maps to initial access'
            THEN 'PASS' ELSE 'FAIL' END AS result, f.why AS got;
