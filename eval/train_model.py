"""Train the review-only second-opinion model (repocheck/ml.py) on DEV rows only.

  python eval/train_model.py --rows <dev results.json> [...] --out repocheck/ml_weights.json

Rows need code-free features (big_eval/benign_big --features). Only packages the rules call SAFE are used:
that is the only place the model acts. Near-copies (identical feature vectors) form a group; groups never
straddle CV folds and each group's weight is split across its members, so a 900-copy spam farm counts like
a few packages, not 900. The threshold is fixed here, on out-of-fold scores, so that extra reviews stay
under --max-fp of all dev legitimate packages. Needs numpy (training only).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections import Counter, defaultdict

import numpy as np

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from repocheck.ml import applies, vectorize  # noqa: E402


def load(paths):
    rows = []
    for p in paths:
        for r in json.load(open(p, encoding="utf-8")):
            if r.get("split", "dev") == "dev" and "feat" in r and applies(dict(r["feat"], is_package=True)):
                rows.append(r)
    return rows


def fit(X, y, w, l2, iters=1500, lr=0.05):
    n, d = X.shape
    beta, b = np.zeros(d), 0.0
    m1, v1, mb, vb = np.zeros(d), np.zeros(d), 0.0, 0.0
    ws = w / w.sum()
    for t in range(1, iters + 1):
        p = 1 / (1 + np.exp(-np.clip(X @ beta + b, -30, 30)))
        g = ws * (p - y)
        gb, gw = g.sum(), X.T @ g + l2 * beta
        m1 = 0.9 * m1 + 0.1 * gw
        v1 = 0.999 * v1 + 0.001 * gw * gw
        mb = 0.9 * mb + 0.1 * gb
        vb = 0.999 * vb + 0.001 * gb * gb
        c1, c2 = 1 - 0.9 ** t, 1 - 0.999 ** t
        beta -= lr * (m1 / c1) / (np.sqrt(v1 / c2) + 1e-8)
        b -= lr * (mb / c1) / (np.sqrt(vb / c2) + 1e-8)
    return beta, b


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", nargs="+", required=True)
    ap.add_argument("--out")
    ap.add_argument("--max-fp", type=float, default=0.005, help="extra reviews as a share of ALL dev legit packages")
    ap.add_argument("--folds", type=int, default=5)
    a = ap.parse_args()

    rows = load(a.rows)
    n_ben_all = sum(r["label"] == "benign" for r in rows)
    n_mal_all = sum(r["label"] == "malicious" for r in rows)
    safe = [r for r in rows if r["verdict"] == "safe"]
    vecs = [vectorize(r["feat"], r.get("rules", [])) for r in safe]
    y = np.array([r["label"] == "malicious" for r in safe], dtype=float)
    sig = [hashlib.sha1((r["label"] + json.dumps(sorted(v.items()))).encode()).hexdigest() for r, v in zip(safe, vecs)]
    gid = {s: i for i, s in enumerate(dict.fromkeys(sig))}
    g = np.array([gid[s] for s in sig])
    gsize = Counter(g.tolist())
    # vocabulary: features seen in at least 3 distinct groups (rarer ones just memorise samples)
    seen = defaultdict(set)
    for v, gi in zip(vecs, g):
        for k in v:
            seen[k].add(gi)
    vocab = sorted(k for k, s in seen.items() if len(s) >= 3)
    col = {k: i for i, k in enumerate(vocab)}
    X = np.zeros((len(safe), len(vocab)))
    for i, v in enumerate(vecs):
        for k, x in v.items():
            if k in col:
                X[i, col[k]] = x
    w = np.array([1 / gsize[gi] for gi in g])
    for lab in (0, 1):  # balance the two classes
        w[y == lab] /= w[y == lab].sum()
    print(f"dev rows {len(rows)} (legit {n_ben_all}, malware {n_mal_all}); rules-safe {len(safe)} "
          f"(legit {int((y == 0).sum())}, malware {int(y.sum())}); groups {len(gsize)}; features {len(vocab)}")

    rng = np.random.default_rng(20261224)
    groups = np.array(sorted(gsize))
    fold_of = dict(zip(groups.tolist(), rng.permutation(len(groups)) % a.folds))
    fold = np.array([fold_of[gi] for gi in g])
    ben_src = np.array([r.get("cat", "") for r in safe])
    budget = int(a.max_fp * n_ben_all)

    best = None
    for l2 in (1e-3, 3e-4, 1e-4, 3e-5):
        oof = np.zeros(len(safe))
        for k in range(a.folds):
            tr, te = fold != k, fold == k
            beta, b = fit(X[tr], y[tr], w[tr], l2)
            oof[te] = 1 / (1 + np.exp(-np.clip(X[te] @ beta + b, -30, 30)))
        ben_scores = np.sort(oof[y == 0])[::-1]
        thr = ben_scores[budget] if budget < len(ben_scores) else 0.0
        hit = oof > thr
        caught = int((hit & (y == 1)).sum())
        grp_tot = len({gi for gi, yy in zip(g, y) if yy == 1})
        grp_hit = len({gi for gi, h, yy in zip(g, hit, y) if yy == 1 and h})
        fp = int((hit & (y == 0)).sum())
        fp_pop = int((hit & (y == 0) & (ben_src != "random")).sum())
        print(f"l2={l2:g}: threshold {thr:.3f}; extra legit reviews {fp} ({100 * fp / n_ben_all:.2f}% of all legit; "
              f"{fp_pop} of them hand-picked popular); rules-missed malware now reviewed {caught}/{int(y.sum())} "
              f"(+{100 * caught / n_mal_all:.1f} pts of all malware); distinct groups {grp_hit}/{grp_tot}")
        if best is None or grp_hit > best[1]:
            best = (l2, grp_hit, thr)
    l2, _, thr = best
    beta, b = fit(X, y, w, l2)
    if a.out:
        model = {"bias": round(float(b), 5), "threshold": round(float(thr), 5), "l2": l2,
                 "trained_on": "dev split, rules-safe packages only", "max_fp": a.max_fp,
                 "w": {k: round(float(x), 5) for k, x in zip(vocab, beta) if abs(x) > 1e-4}}
        json.dump(model, open(a.out, "w", encoding="utf-8"), indent=0, sort_keys=True)
        print(f"wrote {a.out}: {len(model['w'])} weights, l2={l2:g}, threshold {thr:.3f}")
        top = sorted(model["w"].items(), key=lambda kv: -kv[1])
        print("most malware-like:", ", ".join(k for k, _ in top[:12]))
        print("most legit-like:", ", ".join(k for k, _ in top[-8:]))


if __name__ == "__main__":
    main()
