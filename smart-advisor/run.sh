#!/usr/bin/env bash
# smart-advisor : rebuild a docker host in neo4j from stack.json, then rank its CVEs
#
# ./run.sh [stack.json]           load + knowledge + derive + infer + report
#                                 (overrides from overrides.json, or OVR=other.json ./run.sh)
# ./run.sh facts                  what it derived about every container, with reasons
# ./run.sh report                 just the report (after a run)
# ./run.sh explain CVE-ID
# ./run.sh test                   tests/stack.json + fake CVEs -> asserts (wipes the last real run)
# ./run.sh reset                  delete smart-advisor nodes (CVE graph + ../advisor untouched)
set -euo pipefail
cd "$(dirname "$0")"
set -a; . ../.env; set +a

q() {
  docker exec -i -e NEO4J_USERNAME=neo4j -e NEO4J_PASSWORD="$NEO4J_PASSWORD" \
    cve-neo4j cypher-shell --format plain "$@"
}

# load + knowledge + derive share one cypher-shell session, thats where $stack / $ovr live
build() {
  local stack="$1" ovr="$2"
  [ -f "$stack" ] || { echo "no such file: $stack (make it with the extractor, see ../cve-kgrag-extractor/EXTRACTOR_PROMPT.md)"; exit 2; }
  [ -f "$ovr" ]   || { echo "no such file: $ovr"; exit 2; }
  echo "# stack: $stack  overrides: $ovr"
  q < 00_reset.cypher
  { python3 -I tools/json2param.py stack="$stack" ovr="$ovr"
    cat 01_load.cypher 02_knowledge.cypher 03_derive.cypher; } | q
  echo "# 04_infer"; q < 04_infer.cypher
}

case "${1:-all}" in
  all)     build stack.json "${OVR:-overrides.json}"; q < 05_report.cypher ;;
  *.json)  build "$1" "${OVR:-overrides.json}"; q < 05_report.cypher ;;
  facts)   q < 07_facts.cypher ;;
  report)  q < 05_report.cypher ;;
  explain) q -P "{cve: '${2:?usage: ./run.sh explain CVE-ID}'}" < 06_explain.cypher ;;
  reset)   q < 00_reset.cypher ;;
  test)
    trap 'q < tests/cleanup.cypher; q < 00_reset.cypher' EXIT
    q < tests/fixtures.cypher
    build tests/stack.json tests/overrides.json > /dev/null
    out=$(q < tests/asserts.cypher)
    echo "$out"
    if grep -q '"FAIL"' <<<"$out"; then echo "TESTS FAILED"; exit 1; fi
    echo "all tests passed" ;;
  *) echo "unknown command: $1"; exit 2 ;;
esac
