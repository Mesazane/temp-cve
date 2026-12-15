// fake products + fake CVEs with known answers, everything gets :SmartTest so cleanup.cypher
// can remove it. the fake STACK is tests/stack.json + tests/overrides.json, it goes through
// the real loader + derivation, so the tests check those too

UNWIND ['test:proxy', 'test:app', 'test:lan', 'test:internal', 'test:vpn', 'test:sock', 'test:runtime'] AS k
CREATE (:Product:SmartTest {key: k, vendor: 'test', name: '__' + replace(k, ':', '_')});
// only reachable by guessing the image name acme/__test_guess
CREATE (:Product:SmartTest {key: 'acme:__test_guess', vendor: 'acme', name: '__test_guess'});

UNWIND [
  // TEST-0001: the "#1" case. KEV, 9.8, network, pre-auth, on the internet-facing proxy
  {id:'TEST-0001', p:'test:proxy',    kev:true,  pub:'2026-02-01', s:9.8, av:'NETWORK', pr:'NONE', c:'HIGH', i:'HIGH', a:'HIGH'},
  // TEST-0002: local-only, old, mid score, on the proxy
  {id:'TEST-0002', p:'test:proxy',    kev:false, pub:'2020-01-01', s:5.0, av:'LOCAL',   pr:'LOW',  c:'LOW',  i:'NONE', a:'NONE'},
  // TEST-0003: critical pre-auth on a lan app routed by the proxy, behind forward-auth
  {id:'TEST-0003', p:'test:app',      kev:false, pub:'2026-02-01', s:9.8, av:'NETWORK', pr:'NONE', c:'HIGH', i:'HIGH', a:'HIGH'},
  // TEST-0004: same bug, plain lan app
  {id:'TEST-0004', p:'test:lan',      kev:false, pub:'2026-02-01', s:9.8, av:'NETWORK', pr:'NONE', c:'HIGH', i:'HIGH', a:'HIGH'},
  // TEST-0005: DoS-only high on the lan app
  {id:'TEST-0005', p:'test:lan',      kev:false, pub:'2026-02-01', s:7.5, av:'NETWORK', pr:'NONE', c:'NONE', i:'NONE', a:'HIGH'},
  // TEST-0006: same as TEST-0001 but published years before the image was built (premise N3)
  {id:'TEST-0006', p:'test:proxy',    kev:true,  pub:'2019-01-01', s:9.8, av:'NETWORK', pr:'NONE', c:'HIGH', i:'HIGH', a:'HIGH'},
  // TEST-0007: pre-auth but CVSS 3.1 on the lan app
  {id:'TEST-0007', p:'test:lan',      kev:false, pub:'2026-02-01', s:3.1, av:'NETWORK', pr:'NONE', c:'LOW',  i:'NONE', a:'NONE'},
  // TEST-0008 / TEST-0009: same critical pre-auth bug, internal-only vs vpn-only
  {id:'TEST-0008', p:'test:internal', kev:false, pub:'2026-02-01', s:9.8, av:'NETWORK', pr:'NONE', c:'HIGH', i:'HIGH', a:'HIGH'},
  {id:'TEST-0009', p:'test:vpn',      kev:false, pub:'2026-02-01', s:9.8, av:'NETWORK', pr:'NONE', c:'HIGH', i:'HIGH', a:'HIGH'},
  // TEST-0010: high pre-auth on a lan container whose product was only GUESSED (premise P1)
  {id:'TEST-0010', p:'acme:__test_guess', kev:false, pub:'2026-02-01', s:7.5, av:'NETWORK', pr:'NONE', c:'HIGH', i:'HIGH', a:'HIGH'},
  // TEST-0011: critical pre-auth on an internal container that mounts docker.sock (R9)
  {id:'TEST-0011', p:'test:sock',     kev:false, pub:'2026-02-01', s:9.8, av:'NETWORK', pr:'NONE', c:'HIGH', i:'HIGH', a:'HIGH'},
  // TEST-0012: local container escape in the runtime (R8)
  {id:'TEST-0012', p:'test:runtime',  kev:false, pub:'2026-02-01', s:7.8, av:'LOCAL',   pr:'LOW',  c:'HIGH', i:'HIGH', a:'HIGH',
   d:'A container escape in the runtime lets a process\nreach the host filesystem.'}
] AS t
MATCH (p:Product:SmartTest {key: t.p})
CREATE (c:CVE:SmartTest {id: t.id, is_in_kev: t.kev, published_date: t.pub + 'T00:00:00.000',
  cvss_v3_base_score: t.s, cvss_v3_attack_vector: t.av, cvss_v3_privileges_required: t.pr,
  cvss_v3_user_interaction: 'NONE', cvss_v3_confidentiality_impact: t.c,
  cvss_v3_integrity_impact: t.i, cvss_v3_availability_impact: t.a,
  description: coalesce(t.d, 'test')})
CREATE (c)-[:AFFECTS]->(p);
