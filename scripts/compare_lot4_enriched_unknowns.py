"""Paired replay of 13 named historical UNKNOWNs using current validated checks.

This is an evidence-enhanced replay of the SAME NAMED synthetic scenarios,
with equivalent regenerated local bytes from their original test builders.
It does not claim to replay a real remote transfer, or to evaluate all 66
UNKNOWNs with new evidence. The 155-row historical data remains untouched.
"""
import hashlib
import json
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
    # The historical byte-only fixture declares an image but contains
    # arbitrary bytes. Use a valid synthetic PNG only in the enriched replay.
    from test_lot4_png_dimensions import make_png
    raw = make_png(2, 2)
    for path in (*sender_paths.values(), *receiver_paths.values()):
        path.write_bytes(raw)
    for manifest in (sent, received):
        for artifact in manifest["artifacts"]:
            artifact["content_sha256"] = hashlib.sha256(raw).hexdigest()
            artifact["size_bytes"] = len(raw)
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


def prepare_authenticated_replay(plan, handoffs, transfers, folder, *, after_handoff=None,
                                 rejection_callbacks=None):
    """Prepare real signed logs for a synthetic local transport replay.

    Each transfer maps (handoff_id, artifact_id) to (sender path, receiver
    callback). The callback observes the synthetic transport buffer, not a
    fabricated signed verdict. Keys and trust policy are test-only.
    An optional callback runs after each pair of logs has been closed,
    allowing a test to verify arrivals before executing the next step.
    """
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from handoff_monitor import ObservedSender, ObservedReceiver
    from handoff_monitor.receiver_registry import ReceiverTrustRegistry

    root = Path(folder).resolve()
    registry = ReceiverTrustRegistry(root / "replay-trust.sqlite")
    sources = {}
    sender_ids = {}
    receiver_ids = {}
    for index, hop in enumerate(handoffs):
        sent = hop["sent"]
        hid = sent["handoff_id"]
        sender_id, receiver_id = sent["from_step"], sent["to_step"]
        sender_ids[hid], receiver_ids[hid] = sender_id, receiver_id
        for stage, participant in (("sender_dispatch", sender_id),
                                   ("receiver_arrival", receiver_id)):
            key = Ed25519PrivateKey.generate()
            public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
            pin = hashlib.sha256(public).hexdigest()
            source_id = f"replay-{index}-{stage}"
            key_id = source_id
            path = root / (source_id + ".jsonl")
            if stage == "sender_dispatch":
                registry.enroll_sender_key(sender_id=participant, key_id=key_id,
                    public_key=public, independently_expected_sha256=pin)
                sender_key, sender_key_id, sender_log = key, key_id, path
            else:
                registry.enroll_pinned_key(receiver_id=participant, key_id=key_id,
                    public_key=public, independently_expected_sha256=pin)
                receiver_key, receiver_key_id, receiver_log = key, key_id, path
            registry.enroll_transfer_source(source_id=source_id, location=path,
                stage=stage, participant_id=participant, key_id=key_id)
            sources[source_id] = path
        with sender_log.open("x", encoding="utf-8") as dispatch_log, \
                receiver_log.open("x", encoding="utf-8") as arrival_log:
            for artifact in sent["artifacts"]:
                aid = artifact["artifact_id"]
                source, receive = transfers[(hid, aid)]
                buffer = []

                def send(data, context):
                    buffer.append(data)
                    return True

                sender = ObservedSender(send=send, sender_id=sender_id,
                    key_id=sender_key_id, private_key=sender_key)
                receiver = ObservedReceiver(
                    receive=lambda context: receive(tuple(buffer)),
                    receiver_id=receiver_id, key_id=receiver_key_id,
                    private_key=receiver_key)
                dispatch = sender.send(plan=plan, sent=sent, artifact_id=aid,
                                       file_path=source)
                reject = (rejection_callbacks or {}).get((hid, aid))
                rejection = None
                if reject is None:
                    _, arrival = receiver.receive(plan=plan, sent=sent, artifact_id=aid)
                else:
                    from handoff_monitor.receiver_adapter import observe_rejection
                    arrival, rejection = observe_rejection(
                        plan=plan, sent=sent, artifact_id=aid, receiver_id=receiver_id,
                        key_id=receiver_key_id, private_key=receiver_key,
                        receive=lambda *_: receive(tuple(buffer)), reject=reject)
                dispatch_log.write(json.dumps(dispatch["dispatch"]) + "\n")
                arrival_log.write(json.dumps(arrival) + "\n")
                if rejection is not None:
                    arrival_log.write(json.dumps(rejection) + "\n")
        if after_handoff is not None:
            after_handoff(hop, dict(sources), registry,
                          dict(sender_ids), dict(receiver_ids))
    return dict(sources=sources, registry=registry,
                sender_ids_by_handoff=sender_ids,
                receiver_ids_by_handoff=receiver_ids)


def replay_authenticated_base_case(name, folder):
    """Replay one of the two historical base reception cases."""
    return _replay_authenticated_single(
        prepare_reception_base_case(name, folder), folder)


def replay_authenticated_format_case(name, folder):
    """Replay one of the eleven original typed reception cases."""
    return _replay_authenticated_single(
        prepare_reception_format_case(name, folder), folder)


def _replay_authenticated_single(prepared, folder):
    """Replay a historical base case with independently observed local arrival."""
    from handoff_monitor import verify_collected_transfers

    plan, sent, received, sender_files, receiver_files = (
        prepared)
    # The historical builder updates hashes but not declared sizes. Enrich
    # the measurement from the original fixture, not from signed log claims.
    for manifest in (sent, received):
        for artifact in manifest["artifacts"]:
            artifact["size_bytes"] = sender_files[artifact["artifact_id"]].stat().st_size
    handoffs = [{"sent": sent, "received": received}]
    hid = sent["handoff_id"]
    transfers = {(hid, aid): (path, lambda buffer: buffer[0] if buffer else None)
                 for aid, path in sender_files.items()}
    config = prepare_authenticated_replay(plan, handoffs, transfers, folder)
    return verify_collected_transfers(
        plan, handoffs, **config,
        file_evidence={hid: {"sender_files": sender_files,
                             "receiver_files": receiver_files}})


def replay_authenticated_journey_case(name, folder):
    """Enrich the historical two-hop topology with real synthetic PNG bytes."""
    from handoff_monitor import verify_collected_transfers
    from test_lot4_png_dimensions import make_png

    plan, handoffs = prepare_reception_journey_case(name)
    root = Path(folder)
    raw = make_png(2, 2)
    first_path = root / "journey-a.png"
    relay_path = root / "journey-b.png"
    first_path.write_bytes(raw)
    transfers = {}
    for index, hop in enumerate(handoffs):
        for manifest in (hop["sent"], hop["received"]):
            for artifact in manifest["artifacts"]:
                # Canonical journey uses a placeholder hash and no bytes.
                # Preserve topology/version/checks; replace only measurement.
                artifact["content_sha256"] = hashlib.sha256(raw).hexdigest()
                artifact["size_bytes"] = len(raw)
        hid = hop["sent"]["handoff_id"]
        aid = hop["sent"]["artifacts"][0]["artifact_id"]
        if index == 0:
            def receive_at_relay(buffer):
                if not buffer:
                    return None
                relay_path.write_bytes(buffer[0])
                return relay_path.read_bytes()
            transfers[(hid, aid)] = (first_path, receive_at_relay)
        else:
            transfers[(hid, aid)] = (
                relay_path, lambda buffer: buffer[0] if buffer else None)
    config = prepare_authenticated_replay(plan, handoffs, transfers, folder)
    file_evidence = {
        hid: {"sender_files": {aid: path}}
        for (hid, aid), (path, _) in transfers.items()
    }
    return verify_collected_transfers(
        plan, handoffs, **config, file_evidence=file_evidence)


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
