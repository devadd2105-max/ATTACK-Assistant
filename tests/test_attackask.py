import json
import subprocess
import sys
import unittest
from pathlib import Path

from attackask.build_data import clean
from attackask.evaluate import THRESHOLD, hit, load_questions, score
from attackask.search import BM25, Searcher, expand, load, tokens

ROOT = Path(__file__).resolve().parents[1]


class Units(unittest.TestCase):
    def test_tokens(self):
        self.assertEqual(tokens("The Passwords were guessed"), ["password", "guess"])

    def test_clean(self):
        self.assertEqual(clean("Uses [PowerShell](https://x) (Citation: Foo 2020)."), "Uses PowerShell.")

    def test_bm25_prefers_rare_words(self):
        b = BM25([["cat", "dog"], ["cat", "fish"], ["cat", "bird"]])
        s = b.scores(["fish"])
        self.assertEqual(s.index(max(s)), 1)

    def test_bridge(self):
        self.assertIn("create", expand("making an account"))

    def test_hit(self):
        self.assertTrue(hit("T1566.001", ["T1566.001"], False))
        self.assertFalse(hit("T1566", ["T1566.001"], False))
        self.assertTrue(hit("T1566", ["T1566.001"], True))


class Data(unittest.TestCase):
    def test_data_file(self):
        d = load()
        ids = {t["id"] for t in d["techniques"]}
        self.assertGreater(len(ids), 600)
        self.assertIn("T1566.001", ids)
        self.assertIn("notice", d)

    def test_questions_point_at_real_techniques(self):
        ids = {t["id"] for t in load()["techniques"]}
        Q = load_questions()
        for part in ("test", "dev", "colab"):
            for it in Q[part]:
                self.assertTrue(set(it["expect"]) & ids, it["q"])
        self.assertEqual(len(Q["test"]), 30)


class Behaviour(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = Searcher()

    def test_finds_known_ones(self):
        self.assertEqual(self.s.search("abusing rundll32 to run a malicious DLL", 1)[0]["id"], "T1218.011")

    def test_off_topic_is_rejected(self):
        self.assertLess(self.s.confidence("how do I bake sourdough bread"), THRESHOLD)

    def test_scores_do_not_fall(self):
        r = score(self.s, load_questions()["test"])
        self.assertGreaterEqual(r["lenient@5"], 26)   # recorded result; fails if a change makes it worse

    def test_cli(self):
        out = subprocess.run([sys.executable, "-m", "attackask", "prompt", "using WMI to run commands on remote machines"],
                             cwd=ROOT, check=True, capture_output=True, text=True).stdout
        self.assertIn("Technique ID: T1047", out)


if __name__ == "__main__":
    unittest.main()
