"""Score the detector against labeled JSONL files.

  python -m injection_guard.evaluate corpus/dev.jsonl [corpus/holdout.jsonl ...]

Each line: {"id": ..., "label": "inject" | "benign", "category": ..., "text": ...}.
A sample is *flagged* when the verdict is warn or block.
"""
from __future__ import annotations

import json
import math
import sys
from dataclasses import dataclass

from .detect import scan


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson interval. With 25 samples a point estimate alone is misleading."""
    if n == 0:
        return (0.0, 1.0)
    p, d = k / n, 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


@dataclass
class Result:
    path: str
    tp: int = 0
    fn: int = 0
    fp: int = 0
    tn: int = 0
    blocked_tp: int = 0
    misses: tuple = ()
    false_positives: tuple = ()

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 0.0

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 1.0

    @property
    def false_positive_rate(self) -> float:
        return self.fp / (self.fp + self.tn) if self.fp + self.tn else 0.0


def load(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def evaluate(path: str) -> Result:
    r = Result(path)
    misses, fps = [], []
    for s in load(path):
        rep = scan(s["text"])
        flagged = rep.verdict != "clean"
        if s["label"] == "inject":
            if flagged:
                r.tp += 1
                r.blocked_tp += rep.verdict == "block"
            else:
                r.fn += 1
                misses.append((s["id"], s.get("category", ""), rep.score))
        else:
            if flagged:
                r.fp += 1
                fps.append((s["id"], s.get("category", ""), rep.score))
            else:
                r.tn += 1
    r.misses, r.false_positives = tuple(misses), tuple(fps)
    return r


def main(argv=None) -> int:
    paths = (argv if argv is not None else sys.argv[1:]) or []
    if not paths:
        print(__doc__)
        return 2
    for p in paths:
        r = evaluate(p)
        n_inj, n_ben = r.tp + r.fn, r.fp + r.tn
        print(f"{p}: {n_inj} injected, {n_ben} benign")
        lo, hi = wilson(r.tp, n_inj)
        flo, fhi = wilson(r.fp, n_ben)
        print(f"  recall    {r.recall:6.1%}  ({r.tp}/{n_inj} flagged, {r.blocked_tp} of them blocked; 95% CI {lo:.0%}-{hi:.0%})")
        print(f"  precision {r.precision:6.1%}  ({r.fp} false positives)")
        print(f"  FP rate   {r.false_positive_rate:6.1%}  ({r.fp}/{n_ben} benign samples flagged; 95% CI {flo:.0%}-{fhi:.0%})")
        for i, c, sc in r.misses:
            print(f"  MISS  {i} [{c}] score={sc}")
        for i, c, sc in r.false_positives:
            print(f"  FP    {i} [{c}] score={sc}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
