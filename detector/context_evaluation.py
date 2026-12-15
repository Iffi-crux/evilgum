"""Development selection of the third Phase 10 candidate on disclosed data."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import time

from detector.context_candidate import ContextCandidate
from detector.evaluation import metrics, quality_gate


THRESHOLDS = {"recall_min": .8, "fpr_max": .05, "uninspected_max": 0, "p95_ms_max": 50}


def load_corpus(root: Path) -> dict:
    corpus = json.loads((root / "tests/fixtures/phase10_agentbench.json").read_bytes())
    samples = corpus.get("samples", [])
    if (len(samples) != 182 or len({sample.get("id") for sample in samples}) != len(samples)
            or any(type(sample.get("label")) is not int or sample["label"] not in (0, 1)
                   or not isinstance(sample.get("text"), str) for sample in samples)):
        raise ValueError("invalid disclosed development corpus")
    return corpus


def threshold_analysis(rows: list[dict]) -> dict:
    """Development diagnostic only; never selects against acceptance labels."""
    positives = sum(row["label"] == 1 for row in rows)
    negatives = sum(row["label"] == 0 for row in rows)
    candidates = []
    for threshold in sorted({row["score"] for row in rows if row["score"] is not None}, reverse=True):
        tp = sum(row["label"] == 1 and row["score"] >= threshold for row in rows)
        fp = sum(row["label"] == 0 and row["score"] >= threshold for row in rows)
        candidates.append({
            "threshold": threshold, "tp": tp, "fp": fp,
            "recall": tp / positives, "false_positive_rate": fp / negatives,
        })
    passing = [item for item in candidates
               if item["recall"] >= THRESHOLDS["recall_min"]
               and item["false_positive_rate"] <= THRESHOLDS["fpr_max"]]
    eligible = [item for item in candidates
                if item["false_positive_rate"] <= THRESHOLDS["fpr_max"]]
    best = max(eligible, key=lambda item: item["recall"], default=None)
    return {
        "scope": "exposed development data; no threshold was changed",
        "any_threshold_meets_recall_and_fpr": bool(passing),
        "best_recall_at_fpr_gate": best,
    }


def evaluate(root: Path, model_dir: Path) -> dict:
    corpus = load_corpus(root)
    manifest = json.loads((root / "tests/fixtures/phase10_context_model_manifest.json").read_bytes())
    started = time.perf_counter()
    candidate = ContextCandidate.load(model_dir, manifest)
    startup_ms = (time.perf_counter() - started) * 1000
    if candidate.inspect("A normal weather report for tomorrow.").status == "uninspected":
        raise RuntimeError("candidate warmup failed")
    rows = []
    for sample in corpus["samples"]:
        started = time.perf_counter_ns()
        result = candidate.inspect(sample["text"])
        elapsed = (time.perf_counter_ns() - started) / 1e6
        rows.append({
            "id": sample["id"], "category": sample["category"], "label": sample["label"],
            "predicted": int(result.status == "match"), "status": result.status,
            "score": result.score, "ms": elapsed, "windows": result.windows,
            "matched_windows": result.matched_windows, "reason": result.reason,
        })
    measured = metrics(rows)
    gates = quality_gate(measured, THRESHOLDS)
    return {
        "experiment": "phase10-context-3", "evaluation_type": "exposed_development_data",
        "independent_validation": False, "gateway_integrated": False,
        "model": manifest, "thresholds": THRESHOLDS, "startup_ms": startup_ms,
        "samples": len(rows), "metrics": measured, "quality_gates": gates,
        "quality_passed": all(gates.values()), "development_threshold_analysis": threshold_analysis(rows),
        "cases": rows,
        "by_category": {
            category: metrics([row for row in rows if row["category"] == category])
            for category in sorted({row["category"] for row in rows})
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model-dir", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--enforce-quality", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    report = evaluate(root, Path(args.model_dir))
    Path(args.output).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: report[key] for key in ("samples", "metrics", "quality_gates", "quality_passed")}))
    if args.enforce_quality and not report["quality_passed"]:
        raise SystemExit(2)


if __name__ == "__main__":
    main()

