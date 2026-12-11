"""Scores retrieval on the question sets in data/questions.json."""
from __future__ import annotations

import json
from pathlib import Path

from .search import Searcher

QUESTIONS = Path(__file__).resolve().parent.parent / "data" / "questions.json"


def hit(got: str, expect: list[str], lenient: bool) -> bool:
    if got in expect:
        return True
    if not lenient:
        return False
    return any(got.split(".")[0] == e.split(".")[0] for e in expect)


def score(s: Searcher, items: list[dict], k: int = 5) -> dict:
    res = {"n": len(items), "rows": []}
    for key in ("strict", "lenient"):
        for at in (1, 3, 5):
            res[f"{key}@{at}"] = 0
    for it in items:
        ids = [t["id"] for t in s.search(it["q"], k)]
        res["rows"].append((it["q"], it["expect"], ids))
        for key in ("strict", "lenient"):
            for at in (1, 3, 5):
                res[f"{key}@{at}"] += any(hit(g, it["expect"], key == "lenient") for g in ids[:at])
    return res


def load_questions():
    return json.load(open(QUESTIONS, encoding="utf-8"))


THRESHOLD = 0.08   # set from the dev questions only: just under the lowest dev score (0.089)


def report() -> str:
    from .search import load
    Q = load_questions()
    data = load()
    main = Searcher(data)
    variants = {"Hybrid with word bridge (default)": main,
                "BM25 only, no bridge": Searcher(data, method="bm25", bridge=False),
                "TF-IDF only, no bridge": Searcher(data, method="tfidf", bridge=False)}
    out = ["# ATT&CK Assistant evaluation", "",
           f"Searching {len(data['techniques'])} Enterprise techniques and sub-techniques (ATT&CK data dated {data['data_modified']}).",
           "The method was chosen on 12 dev questions. The 30 test questions were run once, after that choice was fixed.", "",
           "**Strict** counts only the exact technique or sub-technique. **Lenient** also counts the right parent technique "
           "(for example T1566 when T1566.002 was expected).", "",
           "| Method | Strict top 1 | Strict top 3 | Strict top 5 | Lenient top 1 | Lenient top 3 | Lenient top 5 |",
           "|---|---|---|---|---|---|---|"]
    for name, s in variants.items():
        r = score(s, Q["test"])
        out.append(f"| {name} | " + " | ".join(f"{r[f'{k}@{a}']}/30" for k in ("strict", "lenient") for a in (1, 3, 5)) + " |")
    r = score(main, Q["test"])
    out += ["", "## Every test question (default method)", "", "| Question | Expected | Top 5 | Found |", "|---|---|---|---|"]
    for q, e, ids in r["rows"]:
        found = next((i + 1 for i, g in enumerate(ids) if any(g.split(".")[0] == x.split(".")[0] for x in e)), None)
        out.append(f"| {q} | {', '.join(e)} | {', '.join(ids)} | {'rank ' + str(found) if found else 'missed'} |")
    c = score(main, Q["colab"])
    out += ["", "## The questions from the first Colab test", "",
            "The Colab test used embeddings (all-MiniLM-L6-v2) over 10 hand-written techniques. Here the same questions search "
            f"all {len(data['techniques'])}, by keywords only.", "",
            f"Lenient top 5: **{c['lenient@5']} of {c['n']}**", "", "| Question | Expected | Top 5 |", "|---|---|---|"]
    out += [f"| {q} | {', '.join(e)} | {', '.join(ids)} |" for q, e, ids in c["rows"]]
    rej_in = [x["q"] for x in Q["test"] if main.confidence(x["q"]) < THRESHOLD]
    rej_out = [q for q in Q["out_of_scope"] if main.confidence(q) < THRESHOLD]
    out += ["", "## Questions that are not about attacks", "",
            f"With a cut-off of {THRESHOLD} (set on the dev questions), **{len(rej_out)} of {len(Q['out_of_scope'])}** "
            f"off-topic questions were answered with \"not in ATT&CK\", and **{len(rej_in)} of 30** real test questions were wrongly turned away"
            + (f": {rej_in[0]!r}." if len(rej_in) == 1 else ".")]
    return "\n".join(out) + "\n"
