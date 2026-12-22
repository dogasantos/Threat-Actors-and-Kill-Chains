#!/usr/bin/env python3
"""Build takc.json: threat actors mapped to the ATT&CK kill chain.

The file lists each threat actor with the ATT&CK techniques attributed to it,
grouped by the fourteen Enterprise tactics. Two sources carry per-actor
technique data: the MITRE ATT&CK STIX knowledge base (named Groups) and the
ransomware.live v2 API (ransomware crews). MISP galaxy synonyms reconcile the
names between the two so the same actor is not listed twice. CISA KEV feeds the
yearly statistics in the README; it names no actor, so it adds no technique.

Outputs:
  takc.json      the actor -> kill chain index (the published artifact)
  takc.stats.json  counts the README renders (sources, tactics, years)
  README.md      its matrix, index and statistics blocks are rewritten in place
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

ATTACK_URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
    "master/enterprise-attack/enterprise-attack.json"
)
RANSOMWARE_URL = "https://api.ransomware.live/v2/groups"
MISP_TA_URL = (
    "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json"
)
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)
UA = "ta-kc-indexer (+https://github.com/dogasantos/ta-kc)"

# Tactics are read live from the ATT&CK matrix (shortname + kill-chain order)
# and from the tactic objects (TAxxxx id -> shortname), so an ATT&CK rename such
# as Defense Evasion becoming Stealth in v20 carries through without a code edit.


def fetch_json(url: str, path: str | None, retries: int = 6, pause: float = 65.0):
    if path:
        return json.loads(Path(path).read_text())
    last = None
    for attempt in range(retries):
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        try:
            with urllib.request.urlopen(req, timeout=180) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except Exception as exc:  # noqa: BLE001
            last = exc
            time.sleep(pause)
            continue
        # ransomware.live answers a rate limit with a short {"message": ...}.
        if isinstance(data, dict) and set(data) == {"message"}:
            last = RuntimeError(data["message"])
            time.sleep(pause)
            continue
        return data
    raise SystemExit(f"could not fetch {url}: {last}")


def norm(name: str) -> str:
    """Fold a name for matching: lowercase, strip punctuation and spaces."""
    return "".join(ch for ch in name.lower() if ch.isalnum())


def build_alias_map(misp: dict) -> dict[str, str]:
    """Map every synonym (folded) to one canonical actor name."""
    alias = {}
    for entry in misp.get("values", []):
        canon = entry["value"]
        names = [canon, *entry.get("meta", {}).get("synonyms", [])]
        for n in names:
            alias.setdefault(norm(n), canon)
    return alias


def attack_ref(o):
    for r in o.get("external_references", []):
        if r.get("source_name") == "mitre-attack":
            return r.get("external_id")
    return None


def live(o):
    return not o.get("revoked") and not o.get("x_mitre_deprecated")


def tactic_scheme(attack: dict):
    """Return (ordered slug list from the matrix, {TAxxxx: slug})."""
    objs = attack["objects"]
    by_id = {o["id"]: o for o in objs}
    short = {
        o["id"]: o["x_mitre_shortname"]
        for o in objs
        if o["type"] == "x-mitre-tactic" and live(o)
    }
    ta_to_slug = {
        attack_ref(o): o["x_mitre_shortname"]
        for o in objs
        if o["type"] == "x-mitre-tactic" and live(o) and attack_ref(o)
    }
    matrices = [o for o in objs if o["type"] == "x-mitre-matrix" and live(o)]
    order = []
    if matrices:
        for ref in matrices[0].get("tactic_refs", []):
            if ref in short:
                order.append(short[ref])
    for slug in short.values():
        if slug not in order:
            order.append(slug)
    return order, ta_to_slug


def attack_index(attack: dict):
    """Return groups[name] -> {aliases, attack_id, tactics{slug:set(tech)}}."""
    objs = attack["objects"]

    # technique -> list of tactic slugs
    tech_tactics: dict[str, list[str]] = {}
    tech_eid: dict[str, str] = {}
    for o in objs:
        if o["type"] != "attack-pattern" or not live(o):
            continue
        eid = attack_ref(o)
        if not eid:
            continue
        tech_eid[o["id"]] = eid
        tech_tactics[o["id"]] = [
            ph["phase_name"]
            for ph in o.get("kill_chain_phases", [])
            if ph.get("kill_chain_name") == "mitre-attack"
        ]

    groups: dict[str, dict] = {}
    gid_name: dict[str, str] = {}
    for o in objs:
        if o["type"] != "intrusion-set" or not live(o):
            continue
        name = o["name"]
        gid_name[o["id"]] = name
        groups[name] = {
            "aliases": sorted(set(o.get("aliases", [])) - {name}),
            "attack_id": attack_ref(o),
            "tactics": defaultdict(set),
        }

    for o in objs:
        if o["type"] != "relationship" or o.get("relationship_type") != "uses":
            continue
        src, tgt = o.get("source_ref"), o.get("target_ref")
        if src in gid_name and tgt in tech_tactics:
            name = gid_name[src]
            eid = tech_eid[tgt]
            for slug in tech_tactics[tgt]:
                groups[name]["tactics"][slug].add(eid)
    return groups


def ransomware_index(rl: list, ta_to_slug: dict):
    """Return crews[name] -> {aliases, tactics{slug:set(tech)}} for crews with ttps."""
    crews: dict[str, dict] = {}
    for g in rl:
        if not isinstance(g, dict) or not g.get("ttps"):
            continue
        name = g.get("name") or ""
        if not name:
            continue
        tactics = defaultdict(set)
        for block in g["ttps"]:
            slug = ta_to_slug.get(block.get("tactic_id"))
            if not slug:
                continue
            for t in block.get("techniques", []):
                tid = t.get("technique_id")
                if tid:
                    tactics[slug].add(tid)
        if not tactics:
            continue
        aliases = []
        alt = g.get("altname") or ""
        if alt:
            aliases = [a.strip() for a in alt.replace(";", ",").split(",") if a.strip()]
        crews[name] = {"aliases": aliases, "tactics": tactics}
    return crews


def merge(groups, crews, alias_map):
    """Union ATT&CK groups and ransomware crews, folding aliases to one actor."""
    actors: dict[str, dict] = {}
    canon_of: dict[str, str] = {}

    def canon(name, extra_aliases):
        key = norm(name)
        if key in canon_of:
            return canon_of[key]
        picked = alias_map.get(key)
        if picked and norm(picked) in canon_of:
            canon_of[key] = canon_of[norm(picked)]
            return canon_of[key]
        label = picked or name
        canon_of[key] = label
        canon_of.setdefault(norm(label), label)
        for a in extra_aliases:
            canon_of.setdefault(norm(a), label)
        actors.setdefault(
            label,
            {"aliases": set(), "sources": set(), "ransomware": False,
             "attack_id": None, "tactics": defaultdict(set)},
        )
        return label

    for name, g in groups.items():
        label = canon(name, g["aliases"])
        a = actors[label]
        a["sources"].add("attack")
        a["attack_id"] = a["attack_id"] or g["attack_id"]
        a["aliases"].update(g["aliases"])
        if name != label:
            a["aliases"].add(name)
        for slug, techs in g["tactics"].items():
            a["tactics"][slug].update(techs)

    for name, c in crews.items():
        label = canon(name, c["aliases"])
        a = actors[label]
        a["sources"].add("ransomware.live")
        a["ransomware"] = True
        a["aliases"].update(c["aliases"])
        if name != label:
            a["aliases"].add(name)
        for slug, techs in c["tactics"].items():
            a["tactics"][slug].update(techs)
    return actors


def to_records(actors: dict, tactic_order: list) -> list:
    out = []
    for label in sorted(actors):
        a = actors[label]
        killchain = {}
        for slug in tactic_order:
            techs = a["tactics"].get(slug)
            if techs:
                killchain[slug] = sorted(techs)
        rec = {
            "threat-actor": label,
            "aliases": sorted(x for x in a["aliases"] if x and x != label),
            "sources": sorted(a["sources"]),
            "ransomware": a["ransomware"],
            "killchain": killchain,
        }
        if a["attack_id"]:
            rec["attack-id"] = a["attack_id"]
        out.append(rec)
    return out


def technique_names(attack: dict) -> dict:
    names = {}
    for o in attack["objects"]:
        if o["type"] == "attack-pattern" and live(o):
            eid = attack_ref(o)
            if eid:
                names[eid] = o.get("name", "")
    return names


def kev_year_stats(kev: dict) -> dict:
    per_year = Counter()
    per_year_ransom = Counter()
    for v in kev.get("vulnerabilities", []):
        added = v.get("dateAdded", "")
        if len(added) >= 4 and added[:4].isdigit():
            year = added[:4]
            per_year[year] += 1
            if v.get("knownRansomwareCampaignUse") == "Known":
                per_year_ransom[year] += 1
    years = sorted(per_year)
    return {
        "total": kev.get("count"),
        "catalog_version": kev.get("catalogVersion"),
        "per_year": {y: per_year[y] for y in years},
        "per_year_ransomware": {y: per_year_ransom[y] for y in years},
    }


def compute_stats(records: list, kev_stats: dict, tactic_order: list) -> dict:
    tactic_actor = Counter()
    tactic_tech = defaultdict(set)
    tech_freq = Counter()
    src = Counter()
    for r in records:
        for s in r["sources"]:
            src[s] += 1
        for slug, techs in r["killchain"].items():
            tactic_actor[slug] += 1
            for t in techs:
                tactic_tech[slug].add(t)
                tech_freq[t] += 1
    return {
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "actors": len(records),
        "ransomware_actors": sum(1 for r in records if r["ransomware"]),
        "by_source": dict(src),
        "both_sources": sum(1 for r in records if len(r["sources"]) > 1),
        "tactics": [
            {
                "slug": slug,
                "actors": tactic_actor.get(slug, 0),
                "techniques": len(tactic_tech.get(slug, ())),
            }
            for slug in tactic_order
        ],
        "top_techniques": tech_freq.most_common(15),
        "distinct_techniques": len(tech_freq),
        "kev": kev_stats,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--attack", help="local enterprise-attack.json (default: fetch)")
    ap.add_argument("--ransomware", help="local ransomware.live groups json")
    ap.add_argument("--misp", help="local misp-galaxy threat-actor.json")
    ap.add_argument("--kev", help="local CISA KEV json")
    ap.add_argument("--root", default=".", help="directory to write into")
    args = ap.parse_args()

    attack = fetch_json(ATTACK_URL, args.attack)
    rl = fetch_json(RANSOMWARE_URL, args.ransomware)
    misp = fetch_json(MISP_TA_URL, args.misp)
    kev = fetch_json(KEV_URL, args.kev)

    tactic_order, ta_to_slug = tactic_scheme(attack)
    groups = attack_index(attack)
    crews = ransomware_index(rl, ta_to_slug)
    alias_map = build_alias_map(misp)
    actors = merge(groups, crews, alias_map)
    records = to_records(actors, tactic_order)
    stats = compute_stats(records, kev_year_stats(kev), tactic_order)
    stats["tactic_order"] = tactic_order

    root = Path(args.root)
    (root / "takc.json").write_text(json.dumps(records, indent=2) + "\n")
    (root / "takc.stats.json").write_text(json.dumps(stats, indent=2) + "\n")

    import render

    render.render(root, stats, records, technique_names(attack))
    print(
        f"{stats['actors']} actors "
        f"({stats['by_source'].get('attack', 0)} att&ck, "
        f"{stats['by_source'].get('ransomware.live', 0)} ransomware.live, "
        f"{stats['both_sources']} in both), "
        f"{stats['distinct_techniques']} distinct techniques"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
