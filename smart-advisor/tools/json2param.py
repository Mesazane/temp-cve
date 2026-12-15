"""turn json files into cypher-shell :param lines, so the cypher stays pure (no APOC)

usage: python3 -I tools/json2param.py stack=stack.json ovr=overrides.json
prints one ":param {name: <cypher literal>}" line per file

json and cypher literals are almost the same thing, only the map keys differ
(cypher wants identifiers, so every key gets `backticks`)
"""
import json
import sys


def lit(v):
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    if isinstance(v, str):
        # json escapes (\" \\ \n \uXXXX) are all valid cypher string escapes
        return json.dumps(v, ensure_ascii=True)
    if isinstance(v, list):
        return "[" + ", ".join(lit(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{" + ", ".join("`" + str(k).replace("`", "``") + "`: " + lit(x) for k, x in v.items()) + "}"
    raise TypeError(f"cant turn {type(v).__name__} into cypher")


def main(args):
    if not args:
        sys.exit(__doc__)
    for a in args:
        name, _, path = a.partition("=")
        if not name.isidentifier() or not path:
            sys.exit(f"bad argument {a!r}, want name=file.json")
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
        print(":param {" + name + ": " + lit(data) + "}")


if __name__ == "__main__":
    main(sys.argv[1:])
