"""Native event normalization and collector integration."""
import base64
import json
import tempfile
import unittest
from pathlib import Path

from handoff_monitor.transport_adapter import (
    TransferLogCollector, normalize_dispatch_event, normalize_arrival_event,
)


def candidate(stage="sender_dispatch"):
    sender = stage == "sender_dispatch"
    body = {
        "version": "tdp-sender-dispatch-v1" if sender else "tdp-receiver-arrival-v1",
        "stage": stage, "code": "TRANSPORT_ACCEPTED" if sender else "ARRIVAL_OBSERVED",
        "run_id": "run", "handoff_id": "handoff", "contract_id": "contract",
        "contract_version": "v1", "from_step": "A", "to_step": "B",
        "sent_event_id": "sent", "artifact_id": "artifact",
        "artifact_version_id": "v1", "attempt_number": 1,
        "retry_of_handoff_id": None, "content_sha256": "a" * 64,
        "size_bytes": 10, "key_id": "key",
    }
    if sender:
        body.update(sender_id="A", dispatch_id="dispatch", observation_id="observation")
    else:
        body.update(receiver_id="B", arrival_id="arrival")
    return {"stage": stage, "code": body["code"], "source_id": "source",
            "source_generation": 0, "record_index": 0,
            "record": {"body": body, "signature": base64.b64encode(bytes(64)).decode("ascii")}}


class TransferNormalizationTests(unittest.TestCase):
    def test_native_candidates(self):
        for stage, normalize in (("sender_dispatch", normalize_dispatch_event),
                                 ("receiver_arrival", normalize_arrival_event)):
            original = candidate(stage)
            result = normalize(original)
            self.assertEqual(result["authentication_status"], "NOT_AUTHENTICATED")
            self.assertEqual(result["original_record"], original["record"])
            self.assertIsNot(result["original_record"], original["record"])
            self.assertEqual(result["measurement"]["size_bytes"], 10)

    def test_invalid_measurement_and_missing_fields(self):
        original = candidate()
        original["record"]["body"]["content_sha256"] = "bad"
        with self.assertRaises(ValueError):
            normalize_dispatch_event(original)
        original = candidate()
        del original["record"]["body"]["artifact_version_id"]
        with self.assertRaises(ValueError):
            normalize_dispatch_event(original)

    def test_collector_isolates_invalid_candidates(self):
        valid = candidate()["record"]
        invalid = candidate()["record"]
        invalid["body"]["size_bytes"] = -1
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "events.json"
            log.write_text(json.dumps([valid, invalid]), encoding="utf-8")
            result = TransferLogCollector({"source": log}).poll()["source"]
            self.assertEqual(len(result["normalized_events"]), 1)
            self.assertEqual(result["normalization_errors"][0]["record_index"], 1)
