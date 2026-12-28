import json,subprocess,collections,sys
# licences for the exact lock snapshot (pgp + pqc only), fetched via the port project
m=json.loads(subprocess.check_output("cargo +1.100.1 metadata --locked --format-version 1 --manifest-path port/Cargo.toml",shell=True))
ps=[p for p in m["packages"] if p["source"]]
print("total third-party packages in lock:",len(ps))
v=collections.defaultdict(list)
for p in ps: v[p["name"]].append(p["version"])
print("in two or more versions:",{k:x for k,x in v.items() if len(x)>1})
print("licences:"); [print("  %3d %s"%(n,l)) for l,n in collections.Counter(p["license"] or "NONE:"+p["name"] for p in ps).most_common()]
print("pre-release versions:",[p["name"]+" "+p["version"] for p in ps if "-" in p["version"]])
print("yes" if all(p["source"].startswith("registry+https://github.com/rust-lang/crates.io-index") for p in ps) else "NO","- all from crates.io")
print("| crate | version | licence |\n|---|---|---|")
for p in sorted(ps,key=lambda p:p["name"]): print("|",p["name"],"|",p["version"],"|",p["license"],"|")
