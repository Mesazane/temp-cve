#!/usr/bin/env python3
"""Load the cve-kgrag knowledge graph JSON into Neo4j.

Rewrite of the dataset's scripts/load_neo4j.py, which doesn't match its own data:
  - CVE nodes have nested maps (cvss_v2, cvss_v3) that Neo4j can't store as
    properties, so they get flattened (cvss_v2_base_score, ...)
  - relationship files use product_name / product_key / vendor_name, not
    product / vendor
  - products are keyed "vendor:name" (same name can exist under many vendors),
    so Product gets a unique `key` and a plain index on `name`
  - relationship types come from the data's own relationship_type values
Files are streamed with ijson so the 600MB CVE file never sits in RAM whole.
MERGE everywhere, so re-running is safe.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any, Callable, Iterator

import ijson
from neo4j import GraphDatabase

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("load_neo4j")

NODE_BATCH = 5_000
REL_BATCH = 10_000

# (file, label, unique key property)
NODES = [
    ("cves_nodes.json", "CVE", "id"),
    ("products_nodes.json", "Product", "key"),
    ("vendors_nodes.json", "Vendor", "name"),
    ("cwes_nodes.json", "CWE", "id"),
    ("capecs_nodes.json", "CAPEC", "id"),
    ("mitre_techniques_nodes.json", "Technique", "id"),
    ("mitre_tactics_nodes.json", "Tactic", "id"),
]

RELS = [
    ("cve_cwe_relationships.json", """
        MATCH (a:CVE {id: row.cve_id})
        MATCH (b:CWE {id: row.cwe_id})
        MERGE (a)-[:HAS_WEAKNESS]->(b)"""),
    # no vendor on this file, so a CVE links to every Product with that name
    ("cve_product_relationships.json", """
        MATCH (a:CVE {id: row.cve_id})
        MATCH (b:Product {name: row.product_name})
        MERGE (a)-[:AFFECTS]->(b)"""),
    ("cve_capec_relationships.json", """
        MATCH (a:CVE {id: row.cve_id})
        MATCH (b:CAPEC {id: row.capec_id})
        MERGE (a)-[:HAS_ATTACK_PATTERN]->(b)"""),
    ("cve_mitre_technique_relationships.json", """
        MATCH (a:CVE {id: row.cve_id})
        MATCH (b:Technique {id: row.technique_id})
        MERGE (a)-[:USES_TECHNIQUE]->(b)"""),
    ("cve_mitre_tactic_relationships.json", """
        MATCH (a:CVE {id: row.cve_id})
        MATCH (b:Tactic {id: row.tactic_id})
        MERGE (a)-[:BELONGS_TO_TACTIC]->(b)"""),
    ("product_vendor_relationships.json", """
        MATCH (a:Product {key: row.product_key})
        MERGE (b:Vendor {name: row.vendor_name})
        MERGE (a)-[:MANUFACTURED_BY]->(b)"""),
]


def clean(row: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    """Make a dict storable as Neo4j properties: flatten maps, drop nulls,
    JSON-encode lists that aren't a single primitive type."""
    out: dict[str, Any] = {}
    for k, v in row.items():
        name = f"{prefix}{k}"
        if v is None:
            continue
        if isinstance(v, dict):
            out.update(clean(v, f"{name}_"))
        elif isinstance(v, list):
            items = [x for x in v if x is not None]
            kinds = {type(x) for x in items}
            if len(kinds) <= 1 and kinds <= {str, int, float, bool}:
                out[name] = items
            else:
                out[name] = json.dumps(v)
        else:
            out[name] = v
    return out


def stream(path: Path) -> Iterator[tuple[str | None, dict]]:
    """Yield (key, obj) from a top-level JSON object, or (None, obj) from an array."""
    with path.open("rb") as f:
        head = f.read(64).lstrip()
        f.seek(0)
        if head.startswith(b"{"):
            yield from ijson.kvitems(f, "", use_float=True)
        else:
            for obj in ijson.items(f, "item", use_float=True):
                yield None, obj


def load(driver, path: Path, cypher: str, size: int,
         transform: Callable[[str | None, dict], dict]) -> None:
    if not path.exists():
        log.warning("%s missing, skipping", path.name)
        return
    cypher = "UNWIND $rows AS row " + cypher
    total, batch, t0 = 0, [], time.time()
    with driver.session() as s:
        def flush() -> None:
            nonlocal total, batch
            s.execute_write(lambda tx: tx.run(cypher, rows=batch).consume())
            total += len(batch)
            batch = []
            if total % 100_000 < size:
                log.info("  %s: %s rows", path.name, f"{total:,}")
        for key, obj in stream(path):
            batch.append(transform(key, obj))
            if len(batch) >= size:
                flush()
        if batch:
            flush()
    log.info("%s: %s rows in %.0fs", path.name, f"{total:,}", time.time() - t0)


def wait_for(driver, tries: int = 60) -> None:
    for i in range(tries):
        try:
            driver.verify_connectivity()
            return
        except Exception as e:  # neo4j still booting
            log.info("waiting for neo4j (%s)", type(e).__name__)
            time.sleep(5)
    raise SystemExit("neo4j never came up")


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--kg-dir", required=True, type=Path)
    p.add_argument("--uri", default=os.environ.get("NEO4J_URI", "bolt://localhost:7687"))
    p.add_argument("--user", default=os.environ.get("NEO4J_USER", "neo4j"))
    p.add_argument("--password", default=os.environ.get("NEO4J_PASSWORD"))
    args = p.parse_args()

    if not args.password:
        log.error("no password, set NEO4J_PASSWORD or pass --password")
        return 2
    if not args.kg_dir.is_dir():
        log.error("--kg-dir does not exist: %s", args.kg_dir)
        return 2

    driver = GraphDatabase.driver(args.uri, auth=(args.user, args.password))
    try:
        wait_for(driver)
        with driver.session() as s:
            for _, label, key in NODES:
                s.run(f"CREATE CONSTRAINT IF NOT EXISTS FOR (n:{label}) REQUIRE n.{key} IS UNIQUE")
            s.run("CREATE INDEX IF NOT EXISTS FOR (n:Product) ON (n.name)")
            s.run("CALL db.awaitIndexes(300)")

        for fname, label, key in NODES:
            def node_row(k, obj, key=key):
                row = clean(obj)
                if key == "key":
                    row["key"] = k
                return row
            load(driver, args.kg_dir / fname,
                 f"MERGE (n:{label} {{{key}: row.{key}}}) SET n += row",
                 NODE_BATCH, node_row)

        for fname, cypher in RELS:
            load(driver, args.kg_dir / fname, cypher, REL_BATCH, lambda _k, obj: obj)

        with driver.session() as s:
            for _, label, _ in NODES:
                n = s.run(f"MATCH (n:{label}) RETURN count(n) AS n").single()["n"]
                log.info("  %-9s %s", label, f"{n:,}")
            for rec in s.run("MATCH ()-[r]->() RETURN type(r) AS t, count(r) AS n ORDER BY t"):
                log.info("  %-18s %s", rec["t"], f"{rec['n']:,}")
    finally:
        driver.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
