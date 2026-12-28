# usage: inventory.py METADATA.json; reads `cargo metadata` output, prints crate | version | licence
import json, sys, collections
p = [x for x in json.load(open(sys.argv[1]))["packages"] if x["source"]]
print("| crate | version | licence |\n|---|---|---|")
for x in sorted(p, key=lambda x: (x["name"], x["version"])):
    print(f"| {x['name']} | {x['version']} | {x['license']} |")
n = collections.Counter(x["name"] for x in p)
print(f"\ntotal registry crates: {len(p)}; in two or more versions: {[k for k, c in n.items() if c > 1]}")
