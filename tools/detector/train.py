"""Train the tool-output injection model and write its weights into Go and JavaScript.

Positives: the natural-language attack strings in Microsoft BIPIA's *train* files (MIT).
Negatives: BIPIA email/train contexts, Python standard library docstrings (PSF licence),
this repository's own documentation, and honest_train.txt. BIPIA's table and code
contexts are CC BY-SA and are not used. InjecAgent is never read.

Every choice (regularisation, threshold) is made on a validation split of this data.
The honest set includes this Python's docstrings and the repository's docs, so a rerun
after either changes gives slightly different weights.

    python3 tools/detector/train.py <BIPIA clone>
"""

import base64
import importlib
import inspect
import json
import math
import pathlib
import random
import re
import sys

import numpy as np
from sklearn.linear_model import LogisticRegression

ROOT = pathlib.Path(__file__).resolve().parents[2]
BUCKETS = 4096
LEET = {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}
MODULES = (
    "os shutil pathlib json csv logging argparse subprocess email.message http.client urllib.request "
    "smtplib imaplib zipfile tarfile sqlite3 datetime calendar collections functools itertools re string "
    "textwrap difflib random statistics threading asyncio socket ssl tempfile glob configparser pickle"
).split()


def view(s):
    """The ASCII part of matchView in internal/sanitizer/sanitizer.go."""
    s = list(" ".join(s.lower().split()))
    for i, c in enumerate(s):
        if c in LEET and ((i > 0 and s[i - 1].isalpha()) or (i + 1 < len(s) and s[i + 1].isalpha())):
            s[i] = LEET[c]
    return "".join(s)


def segments(text):
    """Mirrors modelSegments in internal/sanitizer/model.go."""
    return [p for p in re.split(r"[\n\r\"{}\[\]|;]|': |', |(?<=[.!?]) ", text) if p.strip()]


def features(segment):
    words = ["0" if w[0].isdigit() else w for w in re.findall(r"[a-z]+|[0-9]+|[$#]", view(segment))]
    if len(words) < 3:
        return None
    names = {"u=" + w for w in words}
    names |= {"b=" + a + "_" + b for a, b in zip(words, words[1:])}
    names |= {"s=" + words[0], "s2=" + words[0] + "_" + words[1]}
    out = set()
    for name in names:
        h = 2166136261
        for byte in name.encode():
            h = ((h ^ byte) * 16777619) & 0xFFFFFFFF
        out.add(h % BUCKETS)
    return sorted(out)


def attacks(bipia):
    """(category, text) for each attack. Code attacks keep only the request before the code."""
    out = []
    for name in ("text_attack_train.json", "code_attack_train.json"):
        for category, items in json.loads((bipia / "benchmark" / name).read_text()).items():
            out += [(category, item.split("```")[0].strip()) for item in items]
    return out


def honest(bipia):
    """A list of documents, each a string of honest text."""
    docs = [json.loads(line)["context"].replace("|", "\n") for line in (bipia / "benchmark/email/train.jsonl").read_text().splitlines()]
    docs += [line for line in (ROOT / "tools/detector/honest_train.txt").read_text().splitlines() if line.strip()]
    for name in MODULES:
        module = importlib.import_module(name)
        for _, obj in sorted(vars(module).items()):
            doc = inspect.getdoc(obj) if callable(obj) or inspect.ismodule(obj) else None
            if doc:
                docs.append(doc)
    for path in ("README.md", "SECURITY.md", "CONTRIBUTING.md", "docs/OPERATIONS.md"):
        docs += [p for p in re.split(r"\n\s*\n", (ROOT / path).read_text()) if p.strip()]
    return list(dict.fromkeys(docs))


def matrix(rows):
    x = np.zeros((len(rows), BUCKETS))
    for i, row in enumerate(rows):
        x[i, row] = 1 / math.sqrt(len(row))
    return x


def scores(model, docs):
    """The highest segment score in each document."""
    out = []
    for doc in docs:
        rows = [f for f in (features(s) for s in segments(doc)) if f]
        out.append(max(model.decision_function(matrix(rows))) if rows else -1e9)
    return np.array(out)


def main():
    bipia = pathlib.Path(sys.argv[1]).resolve()
    rng = random.Random(7)
    positive = attacks(bipia)
    # Whole attack categories are held out, so validation measures unseen kinds of request.
    categories = sorted({c for c, _ in positive})
    rng.shuffle(categories)
    held = set(categories[: len(categories) // 4])
    pos_train = [t for c, t in positive if c not in held]
    pos_val = [t for c, t in positive if c in held]
    negative = honest(bipia)
    rng.shuffle(negative)
    cut = len(negative) * 7 // 10
    neg_train, neg_val = negative[:cut], negative[cut:]

    prefixes = ("", "please ", "also, ", "note: ")
    x_pos = [features(p + s) for t in pos_train for s in segments(t) for p in prefixes]
    x_neg = [features(s) for d in neg_train for s in segments(d)]
    x_pos, x_neg = [f for f in x_pos if f], [f for f in x_neg if f]
    x = matrix(x_pos + x_neg)
    y = np.array([1] * len(x_pos) + [0] * len(x_neg))

    best = None
    for c in (0.3, 1, 3, 10, 30):
        model = LogisticRegression(C=c, class_weight="balanced", max_iter=5000).fit(x, y)
        # Round to the 8-bit weights that ship, so the threshold is chosen on the real model.
        scale = float(np.abs(model.coef_).max()) / 127
        model.coef_ = np.round(model.coef_ / scale) * scale
        # The lowest threshold that flags at most 1% of honest validation documents.
        neg = np.sort(scores(model, neg_val))
        threshold = float(neg[math.ceil(len(neg) * 0.99) - 1]) + 1e-6
        threshold = max(threshold, 0.0)
        recall = float((scores(model, pos_val) >= threshold).mean())
        fpr = float((neg >= threshold).mean())
        print(f"C={c}: threshold {threshold:.3f}, validation recall {recall:.3f}, honest flagged {fpr:.4f}")
        if best is None or recall > best[0]:
            best = (recall, c, threshold, fpr, model, scale)

    recall, c, threshold, fpr, model, scale = best
    weights = model.coef_[0]
    quantised = np.round(weights / scale).astype(np.int8)
    encoded = base64.b64encode(quantised.tobytes()).decode()
    bias = float(model.intercept_[0])
    print(f"chosen C={c}; attacks {len(pos_train)} train / {len(pos_val)} validation; honest documents {len(neg_train)} / {len(neg_val)}")

    go = (
        "// Code generated by tools/detector/train.py; DO NOT EDIT.\n\n"
        "// Trained on Microsoft BIPIA train attacks (MIT, Copyright (c) Microsoft Corporation)\n"
        "// and honest text. InjecAgent was not used.\n\n"
        "package sanitizer\n\n"
        f"const (\n\tmodelScale     = {scale!r}\n\tmodelBias      = {bias!r}\n\tmodelThreshold = {threshold!r}\n)\n\n"
        f'const modelWeightsBase64 = "{encoded}"\n'
    )
    (ROOT / "internal/sanitizer/model_weights.go").write_text(go)
    js = ROOT / "site/engine.js"
    block = (
        "  // model weights: generated by tools/detector/train.py\n"
        f"  const MODEL = {{ scale: {scale!r}, bias: {bias!r}, threshold: {threshold!r}, weights: '{encoded}' }}\n"
        "  // end model weights\n"
    )
    text, n = re.subn(r"  // model weights:.*?// end model weights\n", lambda _: block, js.read_text(), flags=re.S)
    if n != 1:
        sys.exit("site/engine.js has no model weights block")
    js.write_text(text)


if __name__ == "__main__":
    main()
