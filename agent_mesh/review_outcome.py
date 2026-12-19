"""Aggregate reviewer decisions independently from ACP delivery status."""

from __future__ import annotations

import json
from typing import Any

REQUEST = (
    '\n\nReturn only JSON: {"status":"ok","verdict":"pass|fail|changes_requested",'
    '"defects":[{"id":"D1","severity":"HIGH","file":"","line":0,"fix_hint":""}],'
    '"summary":"..."}. Use an empty defects array for pass.'
)


def _unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(items)
    if len(obj) != len(items):
        raise ValueError("ambiguous response")
    return obj


def _invalid_constant(_: str) -> None:
    raise ValueError("nonfinite number")


def parse_feedback(text: str) -> dict[str, Any]:
    try:
        if len(text) > 131072:
            raise ValueError("oversized review")
        data = json.loads(text, object_pairs_hook=_unique, parse_constant=_invalid_constant)
        if not isinstance(data, dict) or data.get("status") != "ok":
            raise ValueError("missing status")
        # Reject unpaired surrogates and numeric overflow before writing the receipt.
        json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8")
        verdict = data.get("verdict")
        defects = data.get("defects")
        if verdict not in ("pass", "fail", "changes_requested"):
            raise ValueError("missing verdict")
        if not isinstance(defects, list) or not all(isinstance(d, dict) for d in defects):
            raise ValueError("invalid defects")
        return {
            "verdict": "changes_requested" if verdict == "pass" and defects else verdict,
            "defects": defects,
        }
    except (ValueError, RecursionError):
        return {"verdict": "inconclusive", "defects": [{"id": "INVALID_REVIEW"}]}


def aggregate(reviews: list[dict[str, Any]]) -> dict[str, Any]:
    decisions = []
    defects = []
    for review in reviews:
        profile = review["profile_id"]
        valid = review.get("status") == "ok" and review.get("exitCode") == 0
        feedback = review.get("feedback") if valid else None
        if not feedback:
            feedback = {"verdict": "inconclusive", "defects": [{"id": "REVIEW_UNAVAILABLE"}]}
        decisions.append(feedback["verdict"])
        defects.extend({**d, "profile_id": profile} for d in feedback["defects"])
    approved = bool(decisions) and all(v == "pass" for v in decisions) and not defects
    verdict = (
        "pass"
        if approved
        else (
            "fail"
            if "fail" in decisions or not any(v != "inconclusive" for v in decisions)
            else "changes_requested"
        )
    )
    return {"approved": approved, "verdict": verdict, "defects": defects}
