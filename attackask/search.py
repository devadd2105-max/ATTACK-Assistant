"""Search over ATT&CK techniques: BM25 written from scratch, TF-IDF cosine, and the two fused."""
from __future__ import annotations

import json
import math
import re
from collections import Counter
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data" / "techniques.json"
STOP = set("""a an the and or of to in on at for by with from into onto as is are was were be been being it its
this that these those their them they he she we you your our his her can may might will would should could do does
did done so such than then there here which who whom what when where why how not no yes all any some more most other
also only very via using use used uses e g i ie eg""".split())


# Everyday words mapped to the words ATT&CK itself uses. Written from general security vocabulary
# and checked only on the dev questions; the test questions were not looked at while writing it.
BRIDGE = {
    "make": "create", "making": "create", "new": "create",
    "wipe": "clear", "wiping": "clear", "delete": "clear", "deleting": "clear", "erase": "clear",
    "hide": "evasion", "hiding": "evasion", "disguise": "masquerade", "rename": "masquerade", "renaming": "masquerade",
    "pretend": "masquerade", "fake": "masquerade",
    "backdoor": "persistence", "survive": "persistence", "reboot": "persistence",
    "admin": "administrator privilege", "root": "privilege", "rights": "privilege",
    "hop": "lateral remote", "spread": "lateral", "move": "lateral",
    "steal": "credential", "stealing": "credential", "password": "credential",
    "trick": "phishing social engineering", "scam": "phishing",
    "keystroke": "keylogging input capture", "type": "input",
    "ransom": "encrypted impact", "lock": "encrypted",
    "sniff": "network sniffing", "watch": "capture monitor",
    "bug": "exploit vulnerability", "flaw": "exploit vulnerability",
}


def expand(text: str) -> str:
    extra = [BRIDGE[w] for w in re.findall(r"[a-z]+", text.lower()) if w in BRIDGE]
    return text + " " + " ".join(extra)


def tokens(text: str) -> list[str]:
    words = re.findall(r"[a-z0-9]+", text.lower())
    return [_stem(w) for w in words if w not in STOP and len(w) > 1]


def _stem(w: str) -> str:
    """A very light stemmer: enough to join 'passwords'/'password' and 'encrypting'/'encrypt'."""
    for suf, keep in (("ies", "y"), ("ing", ""), ("ed", ""), ("es", ""), ("s", "")):
        if w.endswith(suf) and len(w) - len(suf) >= 4:
            return w[: len(w) - len(suf)] + keep
    return w


def load(path: Path = DATA) -> dict:
    return json.load(open(path, encoding="utf-8"))


def doc_text(t: dict, name_weight: int = 3) -> str:
    return " ".join([t["name"]] * name_weight + [" ".join(t["tactics"]), t["description"], " ".join(t["detections"])])


class BM25:
    def __init__(self, docs: list[list[str]], k1: float = 1.2, b: float = 0.75):
        self.k1, self.b = k1, b
        self.tf = [Counter(d) for d in docs]
        self.len = [len(d) for d in docs]
        self.avg = sum(self.len) / len(docs)
        df = Counter(w for d in docs for w in set(d))
        n = len(docs)
        self.idf = {w: math.log(1 + (n - c + 0.5) / (c + 0.5)) for w, c in df.items()}

    def scores(self, q: list[str]) -> list[float]:
        out = []
        for tf, L in zip(self.tf, self.len):
            s = 0.0
            for w in q:
                f = tf.get(w)
                if f:
                    s += self.idf[w] * f * (self.k1 + 1) / (f + self.k1 * (1 - self.b + self.b * L / self.avg))
            out.append(s)
        return out


class Searcher:
    def __init__(self, data: dict | None = None, method: str = "hybrid", name_weight: int = 3, bridge: bool = True):
        self.bridge = bridge
        from sklearn.feature_extraction.text import TfidfVectorizer
        self.data = data or load()
        self.techs = self.data["techniques"]
        self.method = method
        texts = [doc_text(t, name_weight) for t in self.techs]
        self.bm25 = BM25([tokens(x) for x in texts])
        self.vec = TfidfVectorizer(tokenizer=tokens, token_pattern=None, ngram_range=(1, 2), sublinear_tf=True, min_df=1)
        self.mat = self.vec.fit_transform(texts)

    def _tfidf(self, q: str) -> list[float]:
        return (self.mat @ self.vec.transform([q]).T).toarray().ravel().tolist()

    def search(self, q: str, k: int = 5) -> list[dict]:
        q = expand(q) if self.bridge else q
        bm = self.bm25.scores(tokens(q))
        tf = self._tfidf(q)
        if self.method == "bm25":
            order = sorted(range(len(bm)), key=lambda i: -bm[i])
        elif self.method == "tfidf":
            order = sorted(range(len(tf)), key=lambda i: -tf[i])
        else:   # reciprocal rank fusion of the two
            rb = {i: r for r, i in enumerate(sorted(range(len(bm)), key=lambda i: -bm[i]))}
            rt = {i: r for r, i in enumerate(sorted(range(len(tf)), key=lambda i: -tf[i]))}
            fused = [1 / (60 + rb[i]) + 1 / (60 + rt[i]) for i in range(len(bm))]
            order = sorted(range(len(fused)), key=lambda i: -fused[i])
        return [{**self.techs[i], "bm25": round(bm[i], 2), "cosine": round(tf[i], 3)} for i in order[:k]]

    def confidence(self, q: str) -> float:
        """Best TF-IDF cosine for the question: low means the question is probably not about ATT&CK."""
        return max(self._tfidf(q))
