import json
from pathlib import Path

from callaudit.config import RULE_SEVERITIES
from callaudit.pipeline import PipelineSummary


def evaluate_predictions(summary: PipelineSummary, truth_path: Path) -> dict:
    truth_by_id: dict[str, set[str]] = {}
    with truth_path.open("r", encoding="utf-8") as f:
        for line in f:
            raw = line.strip()
            if not raw:
                continue
            obj = json.loads(raw)
            truth_by_id[obj["call_id"]] = set(obj["expected_rules"])

    pred_by_id: dict[str, set[str]] = {
        r.call_id: {v.rule_id for v in r.violations} for r in summary.results
    }

    per_rule: dict[str, dict] = {}
    total_tp = 0
    total_fp = 0
    total_fn = 0

    for rule_id in sorted(RULE_SEVERITIES.keys(), key=lambda x: int(x[1:])):
        tp = 0
        fp = 0
        fn = 0
        tn = 0
        for cid, exp in truth_by_id.items():
            pred = pred_by_id.get(cid, set())
            in_exp = rule_id in exp
            in_pred = rule_id in pred
            if in_exp and in_pred:
                tp += 1
            elif not in_exp and in_pred:
                fp += 1
            elif in_exp and not in_pred:
                fn += 1
            else:
                tn += 1

        precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

        per_rule[rule_id] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
        }
        total_tp += tp
        total_fp += fp
        total_fn += fn

    micro_p = total_tp / (total_tp + total_fp) if (total_tp + total_fp) > 0 else 1.0
    micro_r = total_tp / (total_tp + total_fn) if (total_tp + total_fn) > 0 else 1.0
    micro_f1 = (2 * micro_p * micro_r / (micro_p + micro_r)) if (micro_p + micro_r) > 0 else 0.0

    return {
        "total_evaluated": len(truth_by_id),
        "micro_precision": round(micro_p, 4),
        "micro_recall": round(micro_r, 4),
        "micro_f1": round(micro_f1, 4),
        "per_rule": per_rule,
    }
