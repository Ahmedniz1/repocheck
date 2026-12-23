"""Second opinion for packages the rules call safe: a small logistic model over code-free features.

It never blocks and never clears anything: when the rules found nothing to block or review and the model's
score is above a threshold fixed on the dev split, the package gets one REVIEW finding. Plain Python and a
JSON weight file, so repocheck stays dependency-free. Trained by eval/train_model.py.
"""
from __future__ import annotations

import json
import math
import os

WEIGHTS = os.path.join(os.path.dirname(__file__), "ml_weights.json")
HOOKS = ("preinstall", "install", "postinstall", "prepare", "preuninstall", "prepublish")


def applies(feat: dict) -> bool:
    """The model only speaks about package-shaped targets that can run something: code files or an install hook.
    A manifest-only package runs nothing; a plain repo is not what it was trained on."""
    return bool(feat.get("is_package")) and (feat.get("n_code", 0) > 0 or bool(feat.get("hooks")))


def vectorize(feat: dict, rules: list[str]) -> dict[str, float]:
    """Feature dict from a features() report (eval/features.py) and the rule ids that fired (any severity)."""
    v: dict[str, float] = {}
    hooks = [h for h in feat.get("hooks", []) if h in HOOKS]
    for h in hooks:
        v["hook:" + h] = 1
    if hooks:
        v["hook:any"] = 1
    for t in feat.get("hook_f", []):
        v["hf:" + t] = 1
    if feat.get("has_setup_py"):
        v["setup_py"] = 1
    n = feat.get("n_code", 0)
    v["log_ncode"] = math.log1p(n)
    v["ncode:0" if n == 0 else "ncode:1-3" if n <= 3 else "ncode:4-15" if n <= 15 else "ncode:16+"] = 1
    files = feat.get("files", [])
    ctx = [f for f in files if {"auto", "run"} & set(f.get("ctx", []))]
    auto = [f for f in files if "auto" in f.get("ctx", [])]
    v["log_nctx"] = math.log1p(len(ctx))
    v["log_nauto"] = math.log1p(len(auto))
    for scope, fl in (("any", files), ("ctx", ctx), ("auto", auto)):
        tags, pairs = set(), set()
        for f in fl:
            tags.update(f["f"])
            gs = sorted({t.split(":")[0] for t in f["f"]})
            pairs.update(f"{a}+{b}" for i, a in enumerate(gs) for b in gs[i + 1:])
        for t in tags:
            v[f"{scope}:{t}"] = 1
        for p in pairs:
            v[f"{scope}2:{p}"] = 1
    if ctx:
        v["ctx_log_kb"] = math.log1p(max(f.get("kb", 0) for f in ctx))
        lp = [f["longest"] for f in ctx if f.get("longest")]
        if lp:
            v["long:any"] = 1
            v["long:log_len"] = math.log1p(max(x["len"] for x in lp))
            for k in ("ws", "b64", "digits", "hex", "alnum"):
                v["long:" + k] = max(x.get(k, 0) for x in lp)
            if any(x.get("packed") for x in lp):
                v["long:packed"] = 1
            if any(x.get("quote_start") for x in lp):
                v["long:quote_start"] = 1
    lay = feat.get("layout") or {}
    for k in lay:
        v["lay:" + k] = 1
    if lay:
        v["lay:log_n"] = math.log1p(sum(lay.values()))
    for r in rules:
        if r != "ML-SECOND-OPINION":
            v["rule:" + r] = 1
    return v


_model = None


def load() -> dict | None:
    global _model
    if _model is None:
        try:
            with open(WEIGHTS, encoding="utf-8") as fh:
                _model = json.load(fh)
        except OSError:
            _model = {}
    return _model or None


def score(v: dict[str, float], model: dict) -> float:
    z = model["bias"] + sum(model["w"].get(k, 0.0) * x for k, x in v.items())
    return 1 / (1 + math.exp(-max(-30.0, min(30.0, z))))


def top_reasons(v: dict[str, float], model: dict, k: int = 3) -> list[str]:
    parts = sorted(((model["w"].get(f, 0.0) * x, f) for f, x in v.items()), reverse=True)
    return [f for c, f in parts[:k] if c > 0]


_SCOPE = {"any": "code", "ctx": "code that runs", "auto": "install-time code", "hf": "install hook",
          "hook": "install hook", "rule": "weak sign", "lay": "package contents", "long": "longest line",
          "any2": "code mixing", "ctx2": "running code mixing", "auto2": "install-time code mixing"}


def describe(k: str) -> str:
    scope, _, rest = k.partition(":")
    return f"{_SCOPE.get(scope, scope)} {rest}".strip() if rest else k
