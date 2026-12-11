"""Turns MITRE's enterprise-attack.json (STIX 2.1) into the compact file the assistant searches.

    python -m attackask.build_data path/to/enterprise-attack.json

The source file is at https://github.com/mitre/cti (enterprise-attack/enterprise-attack.json).
"""
from __future__ import annotations

import json
import re
import sys
from collections import defaultdict
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "data" / "techniques.json"


def clean(text: str) -> str:
    text = re.sub(r"\(Citation:[^)]*\)", "", text or "")
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", text)     # markdown links -> their words
    text = re.sub(r"<code>|</code>", "", text)
    return re.sub(r"[ \t]+", " ", text).replace(" .", ".").strip()


def attack_id(obj) -> str | None:
    for r in obj.get("external_references", []):
        if r.get("source_name") == "mitre-attack":
            return r.get("external_id")
    return None


def build(src: str) -> dict:
    objs = json.load(open(src, encoding="utf-8"))["objects"]
    by_id = {o["id"]: o for o in objs}
    live = lambda o: not o.get("revoked") and not o.get("x_mitre_deprecated")
    tech = {o["id"]: o for o in objs if o["type"] == "attack-pattern" and live(o)}
    mitigations, detections = defaultdict(set), defaultdict(set)
    for r in objs:
        if r["type"] != "relationship" or not live(r) or r["target_ref"] not in tech:
            continue
        src_obj = by_id.get(r["source_ref"])
        if not src_obj or not live(src_obj):
            continue
        if r["relationship_type"] == "mitigates" and src_obj["type"] == "course-of-action":
            mitigations[r["target_ref"]].add(src_obj["name"])
        elif r["relationship_type"] == "detects":
            detections[r["target_ref"]].add(src_obj["name"])
    rows = []
    names = {attack_id(o): o["name"] for o in tech.values()}
    for sid, o in tech.items():
        tid = attack_id(o)
        if not tid:
            continue
        parent = tid.split(".")[0]
        rows.append({
            "id": tid,
            "name": (names.get(parent, "") + ": " + o["name"]) if "." in tid else o["name"],
            "tactics": sorted({p["phase_name"].replace("-", " ").title() for p in o.get("kill_chain_phases", [])
                               if p.get("kill_chain_name") == "mitre-attack"}),
            "platforms": o.get("x_mitre_platforms", []),
            "description": clean(o.get("description", "")),
            "detection": clean(o.get("x_mitre_detection", "")),
            "detections": sorted(detections[sid]),
            "mitigations": sorted(mitigations[sid]),
        })
    rows.sort(key=lambda r: [int(x) for x in r["id"][1:].split(".")])
    modified = max(o.get("modified", "") for o in objs)[:10]
    return {"source": "MITRE ATT&CK Enterprise, https://github.com/mitre/cti", "data_modified": modified,
            "notice": "© The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.",
            "techniques": rows}


if __name__ == "__main__":
    data = build(sys.argv[1])
    OUT.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")))
    print(f"wrote {len(data['techniques'])} techniques (data dated {data['data_modified']}) to {OUT}")
