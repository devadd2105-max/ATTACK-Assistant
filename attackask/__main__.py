"""Command line: python -m attackask {ask,prompt,evaluate}"""
from __future__ import annotations

import argparse
import sys
import textwrap
from pathlib import Path

from .evaluate import THRESHOLD, report
from .search import Searcher

PROMPT = """MITRE ATT&CK RAG Assistant

Use ONLY these techniques:

{context}

Question: {question}

Answer 4-6 sentences, high-school level:
- Reference ATT&CK IDs (Txxxx) prominently
- If unrelated: "Not in ATT&CK knowledge base"

Answer:"""


def first_sentences(text: str, n: int = 2) -> str:
    parts = [p.strip() for p in text.replace("\n", " ").split(". ") if p.strip()]
    return ". ".join(parts[:n]).rstrip(".") + "."


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="attackask", description="Find ATT&CK techniques from a plain-language description.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a1 = sub.add_parser("ask")
    a1.add_argument("question")
    a1.add_argument("-k", type=int, default=5)
    a2 = sub.add_parser("prompt", help="print a grounded prompt to paste into any chat model")
    a2.add_argument("question")
    a2.add_argument("-k", type=int, default=3)
    a3 = sub.add_parser("evaluate")
    a3.add_argument("--report")
    a = ap.parse_args(argv)

    if a.cmd == "evaluate":
        md = report()
        if a.report:
            Path(a.report).write_text(md)
        print(md)
        return 0
    s = Searcher()
    if s.confidence(a.question) < THRESHOLD:
        print("Not in ATT&CK knowledge base: this question does not look like it is about attacker behaviour.")
        return 0
    hits = s.search(a.question, a.k)
    if a.cmd == "prompt":
        ctx = "\n\n".join(f"Technique ID: {t['id']}\nName: {t['name']}\nDescription: {first_sentences(t['description'], 3)}" for t in hits)
        print(PROMPT.format(context=ctx, question=a.question))
        return 0
    for i, t in enumerate(hits, 1):
        url = "https://attack.mitre.org/techniques/" + t["id"].replace(".", "/") + "/"
        print(f"{i}. {t['id']}  {t['name']}  [{', '.join(t['tactics'])}]")
        print(textwrap.indent(textwrap.fill(first_sentences(t["description"]), 92), "   "))
        if t["mitigations"]:
            print(f"   Mitigations: {', '.join(t['mitigations'][:4])}")
        if t["detections"]:
            print(f"   Detection: {t['detections'][0]}")
        print(f"   {url}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
