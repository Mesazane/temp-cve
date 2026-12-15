// ============================================================
// 04_infer.cypher : forward chaining over the derived facts
//   1. candidates  (Component -RUNS-> Product <-AFFECTS- CVE  => SmartFinding)
//   2. fire rules  (SmartFinding -[:SUPPORTED_BY]-> SmartRule)
//   3. combine CFs (MYCIN) + build the "why" string
// safe to re-run, it wipes old findings first
// ============================================================

MATCH (f:SmartFinding) DETACH DELETE f;

// ---- 1. candidates ------------------------------------------------
// guessed = the CVE only reaches this component through guessed products (P1)
MATCH (a:Component)-[r:RUNS]->(:Product)<-[:AFFECTS]-(c:CVE)
WITH a, c, collect(r.how) AS hows
CREATE (a)-[:HAS_FINDING]->(:SmartFinding {component: a.name, cve: c.id,
          guessed: all(h IN hows WHERE h STARTS WITH 'guess')})-[:ABOUT]->(c);

// ---- 2. rules -----------------------------------------------------
// CVSS v3 first, v2 as fallback:
//   score = coalesce(c.cvss_v3_base_score, c.cvss_v2_base_score)
//   av    = coalesce(c.cvss_v3_attack_vector, c.cvss_v2_access_vector)

// R1 IF cve in KEV
MATCH (f:SmartFinding)-[:ABOUT]->(c:CVE) WHERE c.is_in_kev
MATCH (r:SmartRule {id:'R1_KEV'}) MERGE (f)-[:SUPPORTED_BY]->(r);

// R2 IF score >= 9
MATCH (f:SmartFinding)-[:ABOUT]->(c:CVE)
WHERE coalesce(c.cvss_v3_base_score, c.cvss_v2_base_score) >= 9
MATCH (r:SmartRule {id:'R2_CRITICAL'}) MERGE (f)-[:SUPPORTED_BY]->(r);

// R3 IF 7 <= score < 9
MATCH (f:SmartFinding)-[:ABOUT]->(c:CVE)
WITH f, coalesce(c.cvss_v3_base_score, c.cvss_v2_base_score) AS s
WHERE s >= 7 AND s < 9
MATCH (r:SmartRule {id:'R3_HIGH'}) MERGE (f)-[:SUPPORTED_BY]->(r);

// R4 IF attack vector NETWORK AND component reachable from internet
MATCH (a:Component {reach:'internet'})-[:HAS_FINDING]->(f)-[:ABOUT]->(c:CVE)
WHERE coalesce(c.cvss_v3_attack_vector, c.cvss_v2_access_vector) = 'NETWORK'
MATCH (r:SmartRule {id:'R4_EXPOSED'}) MERGE (f)-[:SUPPORTED_BY]->(r);

// R5 IF NETWORK AND no privileges AND no user interaction
MATCH (f:SmartFinding)-[:ABOUT]->(c:CVE)
WHERE coalesce(c.cvss_v3_attack_vector, c.cvss_v2_access_vector) = 'NETWORK'
  AND coalesce(c.cvss_v3_privileges_required, c.cvss_v2_authentication) = 'NONE'
  AND coalesce(c.cvss_v3_user_interaction, 'NONE') = 'NONE'
MATCH (r:SmartRule {id:'R5_PREAUTH'}) MERGE (f)-[:SUPPORTED_BY]->(r);

// R6 IF technique in Initial Access stage
//    OR (R4 AND R5 fired)   <- that combo IS T1190, which the dataset lacks
MATCH (f:SmartFinding)-[:ABOUT]->(c:CVE), (st:SmartStage {name:'Initial Access'})
WHERE EXISTS { (c)-[:USES_TECHNIQUE|BELONGS_TO_TACTIC]->(t)
               WHERE split(t.id, '.')[0] IN st.techniques }
   OR ( EXISTS { (f)-[:SUPPORTED_BY]->(:SmartRule {id:'R4_EXPOSED'}) }
    AND EXISTS { (f)-[:SUPPORTED_BY]->(:SmartRule {id:'R5_PREAUTH'}) } )
MATCH (r:SmartRule {id:'R6_INITIAL_ACCESS'}) MERGE (f)-[:SUPPORTED_BY]->(r);

// R7 IF role is proxy / idp / mgmt
MATCH (a:Component)-[:HAS_FINDING]->(f)
WHERE a.role IN ['proxy', 'idp', 'mgmt']
MATCH (r:SmartRule {id:'R7_CROWN_JEWEL'}) MERGE (f)-[:SUPPORTED_BY]->(r);

// R8 IF component is the container runtime AND (technique in Escape stage OR description says escape)
MATCH (a:Component {role:'runtime'})-[:HAS_FINDING]->(f)-[:ABOUT]->(c:CVE),
      (st:SmartStage {name:'Escape / PrivEsc'})
WHERE EXISTS { (c)-[:USES_TECHNIQUE|BELONGS_TO_TACTIC]->(t)
               WHERE split(t.id, '.')[0] IN st.techniques }
   OR toLower(c.description) =~ '(?s).*(container escape|escape the container|breakout|host filesystem|privilege escalation).*'
MATCH (r:SmartRule {id:'R8_ESCAPE'}) MERGE (f)-[:SUPPORTED_BY]->(r);

// R9 IF component is root on the host (derived in 03_derive)
MATCH (a:Component {host_root:true})-[:HAS_FINDING]->(f)
MATCH (r:SmartRule {id:'R9_HOST_ROOT'}) MERGE (f)-[:SUPPORTED_BY]->(r);

// N1 IF attack vector LOCAL / PHYSICAL
MATCH (f:SmartFinding)-[:ABOUT]->(c:CVE)
WHERE coalesce(c.cvss_v3_attack_vector, c.cvss_v2_access_vector) IN ['LOCAL', 'PHYSICAL']
MATCH (r:SmartRule {id:'N1_LOCAL_ONLY'}) MERGE (f)-[:SUPPORTED_BY]->(r);

// N2 IF pre-auth bug AND every route to the component has an auth middleware
MATCH (a:Component {behind_auth:true})-[:HAS_FINDING]->(f)-[:SUPPORTED_BY]->(:SmartRule {id:'R5_PREAUTH'})
MATCH (r:SmartRule {id:'N2_BEHIND_SSO'}) MERGE (f)-[:SUPPORTED_BY]->(r);

// N3 IF cve published 180+ days before the image was built  (heuristic, no version data in graph)
MATCH (a:Component)-[:HAS_FINDING]->(f)-[:ABOUT]->(c:CVE)
WHERE a.updated IS NOT NULL
  AND date(left(c.published_date, 10)) < a.updated - duration({days: 180})
MATCH (r:SmartRule {id:'N3_PROBABLY_PATCHED'}) MERGE (f)-[:SUPPORTED_BY]->(r);

// N4 IF only availability impact
MATCH (f:SmartFinding)-[:ABOUT]->(c:CVE)
WHERE c.cvss_v3_confidentiality_impact = 'NONE'
  AND c.cvss_v3_integrity_impact = 'NONE'
  AND c.cvss_v3_availability_impact <> 'NONE'
MATCH (r:SmartRule {id:'N4_DOS_ONLY'}) MERGE (f)-[:SUPPORTED_BY]->(r);

// N5 IF score < 4
MATCH (f:SmartFinding)-[:ABOUT]->(c:CVE)
WHERE coalesce(c.cvss_v3_base_score, c.cvss_v2_base_score) < 4
MATCH (r:SmartRule {id:'N5_LOW_SCORE'}) MERGE (f)-[:SUPPORTED_BY]->(r);

// N6 IF only reachable on the docker network / localhost (attacker needs a foothold first)
MATCH (a:Component)-[:HAS_FINDING]->(f) WHERE a.reach IN ['internal', 'local']
MATCH (r:SmartRule {id:'N6_INTERNAL_ONLY'}) MERGE (f)-[:SUPPORTED_BY]->(r);

// N7 IF only reachable over the VPN
MATCH (a:Component {reach:'vpn'})-[:HAS_FINDING]->(f)
MATCH (r:SmartRule {id:'N7_VPN_ONLY'}) MERGE (f)-[:SUPPORTED_BY]->(r);

// P1 IF the product behind this CVE was only guessed from the image name
MATCH (f:SmartFinding {guessed:true})
MATCH (r:SmartRule {id:'P1_GUESSED_PRODUCT'}) MERGE (f)-[:SUPPORTED_BY]->(r);

// ---- 3. combine (MYCIN) ------------------------------------------
//   premise  : applies = product of (1 + cf) over premise rules (1.0 if none fired)
//              every evidence cf gets multiplied by applies first
//   both > 0 : a + b(1 - a)
//   both < 0 : a + b(1 + a)
//   mixed    : (P + N) / (1 - min(|P|, |N|))
MATCH (a:Component)-[:HAS_FINDING]->(f:SmartFinding)
OPTIONAL MATCH (f)-[:SUPPORTED_BY]->(r:SmartRule)
WITH a, f, r ORDER BY r.ord
WITH a, f, collect(r) AS rs
WITH a, f, rs,
     reduce(x = 1.0, r IN [r IN rs WHERE r.kind = 'premise'] | x * (1 + r.cf)) AS applies,
     [r IN rs WHERE r.kind = 'evidence'] AS ev
WITH a, f, applies,
     reduce(x = 0.0, r IN [r IN ev WHERE r.cf > 0] | x + r.cf * applies * (1 - x)) AS P,
     reduce(x = 0.0, r IN [r IN ev WHERE r.cf < 0] | x + r.cf * applies * (1 + x)) AS N,
     [r IN rs WHERE r.cf > 0 | r.why] AS pro,
     [r IN rs WHERE r.cf < 0 | r.why] AS con
SET f.applies = applies,
    f.cf_for = P,
    f.cf_against = N,
    f.cf = CASE WHEN P = 0 OR N = 0 THEN P + N
                ELSE (P + N) / (1 - CASE WHEN abs(P) < abs(N) THEN abs(P) ELSE abs(N) END)
           END,
    f.why = 'affects ' + a.name
          + reduce(s = '', w IN pro | s + ' → ' + w)
          + CASE WHEN size(con) = 0 THEN ''
                 ELSE ' (but: ' + reduce(s = '', w IN con | s + CASE s WHEN '' THEN '' ELSE ', ' END + w) + ')'
            END;
