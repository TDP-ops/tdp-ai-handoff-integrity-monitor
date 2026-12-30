"""Lot 4 small synthetic confusion matrix, executed against the strict engine.

Ground truth is authored per scenario below, independently from engine output.
UNKNOWN cases with no observable ground truth are abstentions, not negatives.
Numbers are suite-specific, not production accuracy estimates.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from test_lot4_adversarial_baseline import AdversarialBaselineTests
from test_lot4_adversarial_rules import CASES, adversarial_case
from test_lot4_adversarial_journey import CASES as JOURNEY_CASES, adversarial_journey, two_hop_baseline
from test_lot4_adversarial_replacements import CASES as REPLACEMENT_CASES, replacement_baseline, replacement_case, compare as compare_replacement
from test_lot4_structural_abstentions import STRUCTURAL_CASES, structural_case
from test_lot4_quality_abstentions import QUALITY_CASES, quality_case
from test_lot4_adversarial_lifecycle import VIOLATIONS as LIFECYCLE_VIOLATIONS, ABSTENTIONS as LIFECYCLE_ABSTENTIONS, compare_lifecycle
from test_lot4_policy_grants import GRANT_VIOLATIONS, GRANT_ABSTENTIONS, compare_grant
from test_lot4_version_transitions import VIOLATIONS as VERSION_VIOLATIONS, ABSTENTIONS as VERSION_ABSTENTIONS, compare_version
from test_lot4_transform_policy import SINGLE_VIOLATIONS as TRANSFORM_SINGLE_VIOLATIONS, JOURNEY_VIOLATIONS as TRANSFORM_JOURNEY_VIOLATIONS, SINGLE_ABSTENTIONS as TRANSFORM_SINGLE_ABSTENTIONS, JOURNEY_ABSTENTIONS as TRANSFORM_JOURNEY_ABSTENTIONS, compare_transform
from test_lot4_csv_structure import CSV_CASES, run_csv_case
from test_lot4_json_structure import JSON_CASES, run_json_case
from test_lot4_wav_structure import WAV_CASES, run_wav_case
from test_lot4_png_dimensions import PNG_CASES, run_png_case
from test_lot4_xlsx_sheets import XLSX_CASES, run_xlsx_case
from test_lot4_xlsx_columns import COLUMN_CASES, run_xlsx_column_case
from test_lot4_docx_paragraphs import DOCX_CASES, run_docx_case
from test_lot4_pdf_pages import PDF_CASES, run_pdf_case
from test_lot4_pdf_page_hash import PDF_HASH_CASES, run_pdf_hash_case
from test_lot4_sqlite_schema import SQLITE_CASES, run_sqlite_case
from test_lot4_image_blur import BLUR_CASES, run_blur_case
from test_lot4_image_ssim import SSIM_CASES, run_ssim_case
from test_lot4_text_segments import TEXT_CASES, run_text_case
from test_lot4_dag_journey import DAG_CASES, run_dag_case
from test_lot4_dag_retries import RETRY_CASES, run_retry_case
from handoff_monitor import compare_handoff_validated, compare_journey_validated


# Category: violation, clean, or evidence_unavailable (not scored binary).
BASE_CASES = (
    ("equal_local_bytes", "clean"),
    ("equal_empty_bytes", "clean"),
    ("equal_binary_bytes", "clean"),
    ("equal_multichunk_bytes", "clean"),
    ("changed_receiver_bytes", "violation"),
    ("missing_receiver_bytes", "evidence_unavailable"),
    ("receiver_not_checked", "evidence_unavailable"),
)


def run(*, include_reception_replay=False):
    rows = []
    runner = AdversarialBaselineTests()
    runner.setUp()
    for name, truth in BASE_CASES:
        verdict = runner.run_case(name)["verdict"]
        rows.append({"case": name, "truth": truth, "verdict": verdict})
    for name, _expected_code in CASES:
        plan, sent, received = adversarial_case(name)
        verdict = compare_handoff_validated(plan, sent, received)["verdict"]
        rows.append({"case": name, "truth": "violation", "verdict": verdict})

    plan, hops = two_hop_baseline()
    rows.append({"case": "valid_two_hop_no_remote_custody",
                 "truth": "evidence_unavailable",
                 "verdict": compare_journey_validated(plan, hops)["verdict"]})
    for name, _expected_code in JOURNEY_CASES:
        plan, hops = adversarial_journey(name)
        verdict = compare_journey_validated(plan, hops)["verdict"]
        rows.append({"case": name, "truth": "violation", "verdict": verdict})

    rows.append({"case": "permitted_replacement_untrusted_grant",
                 "truth": "evidence_unavailable",
                 "verdict": compare_replacement(*replacement_baseline())["verdict"]})
    for name, _expected_code in REPLACEMENT_CASES:
        plan, sent, received = replacement_case(name)
        rows.append({"case": name, "truth": "violation",
                     "verdict": compare_replacement(plan, sent, received)["verdict"]})

    for kind, structure in STRUCTURAL_CASES:
        rows.append({"case": "unsupported_structure_" + kind,
                     "truth": "evidence_unavailable",
                     "verdict": structural_case(kind, structure)["verdict"]})
    kind, structure = STRUCTURAL_CASES[1]
    rows.append({"case": "byte_change_despite_unsupported_pdf_structure",
                 "truth": "violation",
                 "verdict": structural_case(kind, structure, tamper=True)["verdict"]})

    for kind, quality in QUALITY_CASES:
        rows.append({"case": "unsupported_quality_" + quality["check_type"],
                     "truth": "evidence_unavailable",
                     "verdict": quality_case(kind, quality)["verdict"]})
    kind, quality = QUALITY_CASES[0]
    rows.append({"case": "byte_change_despite_unavailable_image_ssim",
                 "truth": "violation",
                 "verdict": quality_case(kind, quality, tamper=True)["verdict"]})

    for name, _expected_code in LIFECYCLE_VIOLATIONS:
        rows.append({"case": name, "truth": "violation",
                     "verdict": compare_lifecycle(name)["verdict"]})
    for name in LIFECYCLE_ABSTENTIONS:
        rows.append({"case": name, "truth": "evidence_unavailable",
                     "verdict": compare_lifecycle(name)["verdict"]})

    for name, _, _ in GRANT_VIOLATIONS:
        rows.append({"case": name, "truth": "violation",
                     "verdict": compare_grant(name)["verdict"]})
    for name, _, _ in GRANT_ABSTENTIONS:
        rows.append({"case": name, "truth": "evidence_unavailable",
                     "verdict": compare_grant(name)["verdict"]})

    for name, _expected_code in VERSION_VIOLATIONS:
        rows.append({"case": name, "truth": "violation",
                     "verdict": compare_version(name)["verdict"]})
    for name in VERSION_ABSTENTIONS:
        rows.append({"case": name, "truth": "evidence_unavailable",
                     "verdict": compare_version(name)["verdict"]})

    for name, _code in TRANSFORM_SINGLE_VIOLATIONS + TRANSFORM_JOURNEY_VIOLATIONS:
        rows.append({"case": name, "truth": "violation",
                     "verdict": compare_transform(name)["verdict"]})
    for name in TRANSFORM_SINGLE_ABSTENTIONS + TRANSFORM_JOURNEY_ABSTENTIONS:
        rows.append({"case": name, "truth": "evidence_unavailable",
                     "verdict": compare_transform(name)["verdict"]})

    for name, truth, _expected in CSV_CASES:
        rows.append({"case": name, "truth": truth,
                     "verdict": run_csv_case(name)["verdict"]})

    for name, truth, _expected in JSON_CASES:
        rows.append({"case": name, "truth": truth,
                     "verdict": run_json_case(name)["verdict"]})

    for name, truth, _expected in WAV_CASES:
        rows.append({"case": name, "truth": truth,
                     "verdict": run_wav_case(name)["verdict"]})

    for name, truth, _expected in PNG_CASES:
        rows.append({"case": name, "truth": truth,
                     "verdict": run_png_case(name)["verdict"]})

    for name, truth, _expected in XLSX_CASES:
        rows.append({"case": name, "truth": truth,
                     "verdict": run_xlsx_case(name)["verdict"]})

    for name, truth, _expected in COLUMN_CASES:
        rows.append({"case": name, "truth": truth,
                     "verdict": run_xlsx_column_case(name)["verdict"]})

    for name, truth, _expected in DOCX_CASES:
        rows.append({"case": name, "truth": truth,
                     "verdict": run_docx_case(name)["verdict"]})

    for name, truth, _expected in PDF_CASES:
        rows.append({"case": name, "truth": truth,
                     "verdict": run_pdf_case(name)["verdict"]})

    for name, truth, _expected in PDF_HASH_CASES:
        rows.append({"case": name, "truth": truth,
                     "verdict": run_pdf_hash_case(name)["verdict"]})

    for name, truth, _expected in SQLITE_CASES:
        rows.append({"case": name, "truth": truth,
                     "verdict": run_sqlite_case(name)["verdict"]})

    for name, truth, _expected in BLUR_CASES:
        rows.append({"case": name, "truth": truth,
                     "verdict": run_blur_case(name)["verdict"]})

    for name, truth, _expected in SSIM_CASES:
        rows.append({"case": name, "truth": truth,
                     "verdict": run_ssim_case(name)["verdict"]})

    for name, truth, _expected in TEXT_CASES:
        rows.append({"case": name, "truth": truth,
                     "verdict": run_text_case(name)["verdict"]})

    for name, truth, _expected in DAG_CASES:
        rows.append({"case": name, "truth": truth,
                     "verdict": run_dag_case(name)["verdict"]})

    for name, truth, _expected in RETRY_CASES:
        rows.append({"case": name, "truth": truth,
                     "verdict": run_retry_case(name)["verdict"]})

    report = score_rows(rows)
    if include_reception_replay:
        report["authenticated_reception_replay"] = reception_replay_report(rows)
        report["authenticated_group2_replay"] = group2_replay_report(rows)
    print(json.dumps(report, indent=2, sort_keys=True))
    expected = {"TP": 69, "FP": 0, "FN": 0, "TN": 20,
                "unknown_violation": 0, "unknown_clean": 0,
                "abstentions_unscored": 66}
    assert report["counts"] == expected, report["counts"]
    return 0


def reception_replay_report(rows):
    """Separate opt-in evidence overlay; do not rewrite historical scores."""
    import tempfile
    from compare_lot4_enriched_unknowns import (
        RECEPTION_BASE_CASES, RECEPTION_FORMAT_BUILDERS, RECEPTION_JOURNEY_CASE,
        replay_authenticated_base_case, replay_authenticated_format_case,
        replay_authenticated_journey_case)

    historical = {row["case"]: row for row in rows}
    cases = [(name, replay_authenticated_base_case) for name in RECEPTION_BASE_CASES]
    cases += [(name, replay_authenticated_format_case) for name in RECEPTION_FORMAT_BUILDERS]
    cases.append((RECEPTION_JOURNEY_CASE, replay_authenticated_journey_case))
    if len(cases) != 14 or len({name for name, _ in cases}) != 14:
        raise AssertionError("Expected exactly 14 reception cases")
    results = []
    for name, replay in cases:
        prior = historical.get(name)
        if prior is None or prior["verdict"] != "UNKNOWN":
            raise AssertionError("Missing historical UNKNOWN: " + name)
        with tempfile.TemporaryDirectory() as folder:
            result = replay(name, folder)
        if result["verdict"] != "PASS":
            raise AssertionError(
                f"{name}: expected PASS with complete authenticated reception "
                f"evidence, got {result['verdict']}")
        results.append({"case": name, "before": prior["verdict"],
                        "after": result["verdict"],
                        "findings": result.get("findings", []),
                        "collection_results": result.get("collection_results", {})})
    return {"scope": "synthetic_authenticated_local_reception",
            "cases": results,
            "historical_scores_unchanged": True}


def group2_replay_report(rows):
    """Replay the eleven historical policy cases without changing baseline scores."""
    import tempfile
    from test_lot5_group2_policy_unknown_audit import (
        GROUPS, replay_authority_cases, replay_authenticated_modification,
        replay_missing_transform_identifiers)

    historical = {row["case"]: row["verdict"] for row in rows}
    groups = {name: group for group, entries in GROUPS.items()
              for name, _ in entries}
    results = replay_authority_cases()
    for name, _ in GROUPS["change_execution_unverified"]:
        with tempfile.TemporaryDirectory() as folder:
            results.append(replay_authenticated_modification(name, folder))
    results.extend(replay_missing_transform_identifiers())
    if len(results) != 11 or len(groups) != 11 or {r["case"] for r in results} != set(groups):
        raise AssertionError("Expected exactly eleven distinct group 2 cases")
    output = []
    for row in results:
        name = row["case"]
        if historical.get(name) != "UNKNOWN":
            raise AssertionError("Missing historical UNKNOWN: " + name)
        # Policy results are keyed by event identifiers, not a JSON array.
        details = dict(row)
        after = details.pop("verdict")
        if "policy_results" in details:
            details["policy_results"] = [
                {"event_key": str(key), "result": value}
                for key, value in details["policy_results"].items()]
        output.append(dict(details, group=groups[name], before=historical[name],
                           after=after))
    return {"scope": "synthetic_group2_evidence_replay",
            "historical_scores_unchanged": True, "cases": output}


def score_rows(rows):
    """Score synthetic ground truth without hiding UNKNOWN among negative cases."""
    counts = {"TP": 0, "FP": 0, "FN": 0, "TN": 0,
              "unknown_violation": 0, "unknown_clean": 0,
              "abstentions_unscored": 0}
    for row in rows:
        truth, verdict = row["truth"], row["verdict"]
        if truth not in ("violation", "clean", "evidence_unavailable"):
            raise ValueError("Unsupported ground truth: " + str(truth))
        if verdict not in ("PASS", "ALERT", "UNKNOWN"):
            raise ValueError("Unsupported verdict: " + str(verdict))
        if truth == "evidence_unavailable":
            if verdict != "UNKNOWN":
                raise AssertionError(
                    f"{row['case']}: expected UNKNOWN without ground truth, got {verdict}")
            counts["abstentions_unscored"] += 1
        elif truth == "violation":
            if verdict == "ALERT":
                counts["TP"] += 1
            elif verdict == "PASS":
                counts["FN"] += 1
            else:
                counts["unknown_violation"] += 1
        else:
            if verdict == "ALERT":
                counts["FP"] += 1
            elif verdict == "PASS":
                counts["TN"] += 1
            else:
                counts["unknown_clean"] += 1

    known = sum(1 for row in rows if row["truth"] != "evidence_unavailable")
    classified = sum(counts[k] for k in ("TP", "FP", "FN", "TN"))
    precision_den = counts["TP"] + counts["FP"]
    recall_den = counts["TP"] + counts["FN"] + counts["unknown_violation"]
    clean_den = counts["TN"] + counts["FP"] + counts["unknown_clean"]
    assert known == classified + counts["unknown_violation"] + counts["unknown_clean"]
    return {
        "scope": "small_synthetic_V0_local_only",
        "total_cases": len(rows),
        "known_ground_truth_cases": known,
        "classified_known_truth_cases": classified,
        "counts": counts,
        "precision_alert_classified": counts["TP"] / precision_den if precision_den else None,
        "recall_alert_including_unknown_as_missed_detection": (
            counts["TP"] / recall_den if recall_den else None),
        "clean_pass_rate_including_unknown_as_unresolved": (
            counts["TN"] / clean_den if clean_den else None),
        "rows": rows,
        "limitations": [
            "No authenticated remote receipt.",
            "UNKNOWN on known violations or known clean cases is counted explicitly.",
            "UNKNOWN without ground truth is excluded from the binary matrix.",
            "Not representative of real-world false-positive or false-negative rates.",
        ],
    }


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--authenticated-reception-replay", action="store_true")
    args = parser.parse_args()
    raise SystemExit(run(include_reception_replay=args.authenticated_reception_replay))
