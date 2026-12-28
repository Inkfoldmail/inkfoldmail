"""Supply-chain facts from `cargo metadata` (reads JSON on stdin; plain text search for `unsafe`)."""
import json, re, sys, pathlib, collections
m = json.load(sys.stdin)
pk = [p for p in m["packages"] if p["source"]]
print("total third-party crates:", len(pk))
by = collections.defaultdict(list)
for p in pk: by[p["name"]].append(p["version"])
print("in more than one version:", {k: v for k, v in by.items() if len(v) > 1} or "none")
print("licences:", dict(collections.Counter(p["license"] or "NONE (licence file: %s)" % p["license_file"] for p in pk).most_common()))
print("| crate | version | licence | `unsafe` lines in src | forbid/deny |\n|---|---|---|---|---|")
for p in sorted(pk, key=lambda p: p["name"]):
    root = pathlib.Path(p["manifest_path"]).parent
    n = 0; attr = set()
    for f in (root / "src").rglob("*.rs"):
        for l in f.read_text(errors="replace").splitlines():
            l = l.split("//")[0]
            a = re.search(r"\b(forbid|deny)\s*\([^)]*\bunsafe_code\b", l)
            if a: attr.add(a[1])
            if re.search(r"\bunsafe\b", l): n += 1
    print("| %s | %s | %s | %d | %s |" % (p["name"], p["version"], p["license"], n, ", ".join(sorted(attr)) or "-"))
