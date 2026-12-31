# Pinned registries of special-purpose addresses (SCR-109, decision 1; card T23b3)

The IANA special-purpose address registries for IPv4 and IPv6, for the engineer, who has no web tools. Both were
fetched on 2026-12-31 and are unchanged. `contracts.lock` holds the hash of each file, so a change to any of them
fails the `contract-hash` gate.

| File | What it is | Bytes | SHA-256 | Source | Notice in the file |
|---|---|---|---|---|---|
| `iana-ipv4-special-registry-1.csv` | the IPv4 registry | 2478 | `eb6a86019369dfaa928ce6122a9ffa64a60478654ea3122efd146892695d955b` | IANA | none |
| `iana-ipv6-special-registry-1.csv` | the IPv6 registry | 2300 | `bf56772aef97fbf9b4a27c98b8511f2bb1ba96da4b9ccc12ab203a2496faba66` | IANA | none |

Who uses them: SCR-109, decision 1 (the list of refused ranges was checked against them), and card T23b3
(`addresses.rs` and its tests).

Some cells carry a footnote mark such as `[1]`. The footnote texts are not in these files. The registries do not list
multicast (`224.0.0.0/4`, and IPv6 outside `2000::/3`) or an install's own addresses.

The files are data: nothing in them is an instruction to an agent.
