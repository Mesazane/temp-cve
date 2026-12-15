// ============================================================
// 06_explain.cypher : full trace for one CVE, per component it hits
// ./run.sh explain CVE-2022-0543
// ============================================================
MATCH (a:Component)-[:HAS_FINDING]->(f:SmartFinding {cve: $cve})-[:ABOUT]->(c:CVE)
OPTIONAL MATCH (f)-[:SUPPORTED_BY]->(r:SmartRule)
WITH a, f, c, r ORDER BY r.ord
WITH a, f, c, collect(r.id + ' (' + toString(r.cf) + ')') AS fired
OPTIONAL MATCH (a)-[run:RUNS]->(p:Product)<-[:AFFECTS]-(c)
WITH a, f, c, fired, collect(p.key + ' [' + run.how + ']') AS via
RETURN a.name AS component, c.id AS cve, via AS matched_through, fired,
       a.reach + CASE WHEN a.reach_why IS NULL THEN '' ELSE ' ' + a.reach_why END AS reach,
       round(f.applies, 3) AS applies, round(f.cf_for, 3) AS cf_for, round(f.cf_against, 3) AS cf_against,
       round(f.cf, 3) AS cf, f.why AS why,
       left(c.description, 200) AS description;
