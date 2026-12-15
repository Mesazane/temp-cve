// ============================================================
// 05_report.cypher : what to patch first
// ============================================================

// ---- top 20 findings ---------------------------------------------
MATCH (a:Component)-[:HAS_FINDING]->(f:SmartFinding)-[:ABOUT]->(c:CVE)
WHERE f.cf > 0
RETURN round(f.cf, 3) AS cf, a.name AS component, c.id AS cve,
       coalesce(c.cvss_v3_base_score, c.cvss_v2_base_score) AS cvss,
       c.is_in_kev AS kev, f.why AS why
ORDER BY cf DESC, cvss DESC, cve DESC
LIMIT 20;

// ---- per compose stack -------------------------------------------
MATCH (s:ComposeStack)-[:HAS_SERVICE]->(a:Component)
OPTIONAL MATCH (a)-[:HAS_FINDING]->(f:SmartFinding)
WITH s, collect(DISTINCT a.name) AS services, max(f.cf) AS worst,
     count(CASE WHEN f.cf >= 0.7 THEN 1 END) AS urgent, count(f) AS findings
RETURN s.name AS stack, size(services) AS services, round(coalesce(worst, 0.0), 3) AS worst_cf,
       urgent, findings
ORDER BY worst_cf DESC, stack;

// ---- patch order per component ---------------------------------------
MATCH (a:Component)
OPTIONAL MATCH (a)-[:HAS_FINDING]->(f:SmartFinding)
WITH a, f ORDER BY f.cf DESC
WITH a, collect(f) AS fs
RETURN a.name AS component, a.role AS role, a.reach AS reach,
       CASE WHEN a.product_from = 'none' THEN 'NOT IN GRAPH (' + a.repo + ')'
            WHEN size(fs) = 0 THEN 'no known CVEs'
            ELSE fs[0].cve END AS worst_cve,
       round(coalesce(fs[0].cf, 0.0), 3) AS worst_cf,
       size([f IN fs WHERE f.cf >= 0.7]) AS urgent,
       size([f IN fs WHERE f.cf > 0 AND f.cf < 0.7]) AS later,
       size(fs) AS total
ORDER BY worst_cf DESC, component;
