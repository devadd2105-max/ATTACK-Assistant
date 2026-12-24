<!-- terminal-header:start -->
<p align="center"><img src="assets/banner.svg" alt="ATT&amp;CK Assistant: Plain-language search over MITRE ATT&amp;CK, scored on a fixed test set" width="100%"></p>

<p align="center"><a href="https://devadd2105-max.github.io/ATTACK-Assistant/"><b>Project page</b></a> · <a href="https://devadd2105-max.github.io/ATTACK-Assistant/#run">Run it</a> · <a href="https://devadd2105-max.github.io/">Portfolio</a> · Built by Balamurugan <b>Devadarshan</b></p>
<!-- terminal-header:end -->

# ATT&CK Assistant

Describe what an attacker did in everyday words, and ATT&CK Assistant finds the matching MITRE ATT&CK techniques, with their tactics, mitigations, detection strategies and links. It can also build a grounded prompt, so any chat model answers only from the techniques it was given.

This grew out of a first test on Google Colab, where I embedded 10 hand-written technique summaries with all-MiniLM-L6-v2. This version searches all 706 Enterprise techniques and sub-techniques from MITRE's own data, and it is scored on a fixed question set.

## Try it

```bash
pip install -r requirements.txt
python -m attackask ask "malware that checks in with its control server every few minutes over HTTPS"
python -m attackask prompt "how attackers move between computers in a network"   # paste into any chat model
python -m attackask evaluate --report reports/evaluation.md
python -m unittest discover -s tests
```

Questions that are not about attacker behaviour get "Not in ATT&CK knowledge base" instead of a forced answer.

## How it searches

1. **BM25**, written from scratch: scores techniques by shared words, giving rare words more weight.
2. **TF-IDF with cosine similarity** over single words and word pairs (scikit-learn).
3. The two rankings are combined with **reciprocal rank fusion**.
4. A short **word bridge** maps everyday words to ATT&CK's vocabulary ("wipe" to "clear", "backdoor" to "persistence"). It was written from general security vocabulary and checked only on the dev questions.

Each technique is indexed by its name (counted three times), tactics, description and detection strategy names.

## Results

12 dev questions were used to choose the method. The 30 test questions in `data/questions.json` were written before that and run once, after the method was fixed. Most avoid the technique's own name, but a few use it (PowerShell, scheduled task, DNS). Full results, question by question: [reports/evaluation.md](reports/evaluation.md).

| Method | Exact technique in top 5 | Right technique family in top 3 | Right family in top 5 |
|---|---|---|---|
| Hybrid with word bridge (default) | 23 of 30 | 24 of 30 | 26 of 30 |
| BM25 only | 23 of 30 | 26 of 30 | 26 of 30 |
| TF-IDF only | 23 of 30 | 22 of 30 | 26 of 30 |

Off-topic questions: 5 of 5 were turned away. One real test question was wrongly turned away.

## What the results say

- **The hybrid method did not beat plain BM25 on the test set**, even though it was better on the dev questions. With 12 dev questions, that difference was noise. BM25 alone would be a fair default.
- **The exact sub-technique is hard.** The right technique family is in the top 5 for 26 of 30 questions, but the exact sub-technique is first for only 11. ATT&CK has many near-identical sub-techniques.
- **Keywords miss meaning.** The 5 questions from the Colab test do worse here (2 of 5 in the top 5): "tools hackers use to execute code" and "ways intruders hop from one machine to another" share almost no words with the techniques they mean. In Colab, embeddings ranked those correctly out of 10 techniques. The next step is running this same 30-question test with embeddings over all 706 techniques, to see whether meaning-based search beats keywords at this size.
- **The off-topic cut-off is blunt.** It turned away "downloading extra hacking tools onto a hacked machine with certutil", even though search ranks the right answer (T1105) first.

## Data and credit

`data/techniques.json` is built from MITRE's [enterprise-attack.json](https://github.com/mitre/cti) by `python -m attackask.build_data path/to/enterprise-attack.json`. The current file is dated 4 Nov 2026; rebuild it when MITRE releases a new version.

© The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation. ATT&CK® is a registered trademark of The MITRE Corporation.

## Layout

```
attackask/build_data.py  turns MITRE's STIX file into data/techniques.json
attackask/search.py      tokeniser, BM25, TF-IDF, fusion, word bridge
attackask/evaluate.py    scoring and the report
data/questions.json      30 test, 12 dev, 5 Colab and 5 off-topic questions
```
