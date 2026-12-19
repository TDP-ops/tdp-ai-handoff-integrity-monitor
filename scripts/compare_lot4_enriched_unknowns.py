"""Paired replay of 13 named historical UNKNOWNs using current validated checks.

This is an evidence-enhanced replay of the SAME NAMED synthetic scenarios,
with equivalent regenerated local bytes from their original test builders.
It does not claim to replay a real remote transfer, or to evaluate all 66
UNKNOWNs with new evidence. The 155-row historical data remains untouched.
"""
import hashlib
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from handoff_monitor import compare_handoff_complete_validated
from test_group4_unknown_reconciliation import bytes_for
from test_lot4_structural_abstentions import load
from test_lot4_xlsx_sheets import build_xlsx
from test_lot4_pdf_pages import make_pdf
from test_lot4_adversarial_baseline import prepare_baseline_case
from test_lot4_csv_structure import prepare_csv_case
from test_lot4_json_structure import prepare_json_case
from test_lot4_text_segments import prepare_text_case
from test_lot4_wav_structure import prepare_wav_case
from test_lot4_png_dimensions import prepare_png_case
from test_lot4_xlsx_sheets import prepare_xlsx_case
from test_lot4_xlsx_columns import prepare_xlsx_column_case
from test_lot4_sqlite_schema import prepare_sqlite_case
from test_lot4_docx_paragraphs import prepare_docx_case
from test_lot4_pdf_pages import prepare_pdf_case
from test_lot4_pdf_page_hash import prepare_pdf_hash_case
from test_lot4_adversarial_journey import two_hop_baseline


RECEPTION_BASE_CASES = ("missing_receiver_bytes", "receiver_not_checked")


def prepare_reception_base_case(name, folder):
    """Reuse historical inputs without assuming receipt evidence."""
    if name not in RECEPTION_BASE_CASES:
        raise ValueError("Unknown base reception case: " + name)
    plan = load("run-plan.json")
    sent, received, sender_paths, receiver_paths = prepare_baseline_case(
        name, folder, load("pass-sent.json"), load("pass-received.json"))
    return plan, sent, received, sender_paths, receiver_paths

RECEPTION_FORMAT_BUILDERS = {
    "csv_receiver_missing": prepare_csv_case,
    "json_receiver_missing": prepare_json_case,
    "text_receiver_unavailable": prepare_text_case,
    "wav_receiver_unavailable": prepare_wav_case,
    "png_receiver_unavailable": prepare_png_case,
    "xlsx_receiver_unavailable": prepare_xlsx_case,
    "xlsx_receiver_columns_unavailable": prepare_xlsx_column_case,
    "sqlite_receiver_missing": prepare_sqlite_case,
    "docx_receiver_unavailable": prepare_docx_case,
    "pdf_receiver_missing": prepare_pdf_case,
    "pdf_stream_receiver_missing": prepare_pdf_hash_case,
}


def prepare_reception_format_case(name, folder):
    """Reuse the original typed scenario without inventing receiver evidence."""
    if name not in RECEPTION_FORMAT_BUILDERS:
        raise ValueError("Unknown format reception case: " + name)
    return RECEPTION_FORMAT_BUILDERS[name](name, folder)


RECEPTION_JOURNEY_CASE = "valid_two_hop_no_remote_custody"


def prepare_reception_journey_case(name):
    """Reuse the original two-hop journey without inventing custody evidence."""
    if name != RECEPTION_JOURNEY_CASE:
        raise ValueError("Unknown journey reception case: " + name)
    return two_hop_baseline()


# Exact historical case IDs. Each input is reconstructed from its original
# synthetic case builder; no customer bytes, model output, or remote custody.
CASES = {
    "csv_duplicate_header": ("csv", "DUPLICATE_CSV_HEADER"),
    "csv_invalid_utf8": ("csv", "INVALID_CSV_UTF8_OR_SYNTAX"),
    "json_duplicate_keys": ("json", "DUPLICATE_JSON_KEYS"),
    "json_invalid_utf8": ("json", "INVALID_JSON_DOCUMENT"),
    "xlsx_missing_worksheet_part": ("xlsx", "XLSX_WORKSHEET_PART_MISSING"),
    "xlsx_corrupt_archive": ("xlsx", "INVALID_XLSX_ARCHIVE"),
    "png_invalid_chunk_crc": ("image", "PNG_CRC_INVALID"),
    "png_truncated_pixel_stream": ("image", "PNG_PIXEL_DATA_TRUNCATED"),
    "wav_truncated_samples": ("audio", "WAV_TRUNCATED_DATA"),
    "sqlite_not_database": ("db_schema", "NOT_SQLITE_DATABASE"),
    "text_invalid_encoding": ("text", "INVALID_TEXT_UTF8"),
    "pdf_false_count_declaration": ("pdf", "PDF_PAGE_COUNT_INCONSISTENT"),
    "pdf_truncated_xref": ("pdf", "PDF_XREF_TARGET_INVALID"),
}


def _bytes(case, path):
    if case == "csv_duplicate_header":
        return b"record_id,record_id\n1,2\n"
    if case == "json_duplicate_keys":
        return b'{"items":[{"id":1}],"items":[{"id":2}]}'
    if case == "xlsx_missing_worksheet_part":
        return build_xlsx(missing_part=True)
    if case == "sqlite_not_database":
        return b"not a SQLite database"
    if case == "text_invalid_encoding":
        return b"begin\n\xff\nend\n"
    if case == "pdf_false_count_declaration":
        return make_pdf(2, false_count=True)
    if case == "pdf_truncated_xref":
        return make_pdf(2).replace(b"xref\n", b"xxxx\n", 1)
    return bytes_for(case, path)


def measure_historical_unknown_replay(rows):
    historical = {row["case"]: row for row in rows}
    if len(historical) != 155 or len(rows) != 155:
        raise AssertionError("Expected exact 155-case baseline")
    prior_unknown = sum(row["verdict"] == "UNKNOWN" for row in rows)
    changes = []
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        for index, (name, (kind, expected_code)) in enumerate(CASES.items()):
            row = historical.get(name)
            if not row or row["verdict"] != "UNKNOWN":
                raise AssertionError("Baseline UNKNOWN case missing: " + name)
            if row["truth"] != "evidence_unavailable":
                raise AssertionError("Unexpected historical truth label: " + name)
            sender, receiver = root / f"sender-{index}", root / f"receiver-{index}"
            raw = _bytes(name, sender)
            sender.write_bytes(raw)
            receiver.write_bytes(raw)
            plan, sent, received = (load("run-plan.json"),
                                    load("pass-sent.json"),
                                    load("pass-received.json"))
            for manifest in (sent, received):
                artifact = manifest["artifacts"][0]
                artifact["kind"] = kind
                # Deliberate additional format health observation: preserve
                # exactly matching local bytes, not proof of transport error.
                artifact["checks"] = {"exact_bytes": True}
                artifact["content_sha256"] = hashlib.sha256(raw).hexdigest()
                artifact["size_bytes"] = len(raw)
            result = compare_handoff_complete_validated(
                plan, sent, received,
                sender_files={"ART-001": sender},
                receiver_files={"ART-001": receiver})
            observed = result["format_results"]["receiver:ART-001"]
            if (result["verdict"] != "ALERT"
                    or observed["status"] != "ALERT"
                    or observed["code"] != expected_code):
                raise AssertionError(
                    f"{name}: expected ALERT/{expected_code}, got "
                    f"{result['verdict']}/{observed}")
            changes.append({
                "case": name, "before": "UNKNOWN", "after": "ALERT",
                "code": observed["code"],
                "evidence": "equivalent synthetic sender/receiver bytes",
                "cause": "format_defect_observed_locally",
            })
    return {
        "method": "matched_historical_cases_with_additional_local_format_evidence",
        "baseline_total_cases": 155,
        "baseline_unknown": prior_unknown,
        "replayed_unknown_cases": len(changes),
        "unknown_to_alert": len(changes),
        "unknown_to_pass": 0,
        "unknown_not_replayed": prior_unknown - len(changes),
        "projected_unknown_if_overlay_applied": prior_unknown - len(changes),
        "projected_alert_if_overlay_applied": (
            sum(row["verdict"] == "ALERT" for row in rows) + len(changes)),
        "scenarios": sorted(changes, key=lambda row: row["case"]),
        "limitations": [
            "Only 13 explicitly reconstructed synthetic cases were replayed.",
            "The remaining UNKNOWNs were NOT re-executed with enhanced evidence.",
            "Historical ground-truth labels remain unchanged; detected bad-format "
            "artifacts were formerly labeled evidence_unavailable.",
            "Format defects also present at sender do not prove transit corruption.",
            "This does not measure remote receiver signatures, true production "
            "accuracy, or a full 155-case enhanced run.",
        ],
    }
