"""Regression cases for bounded transfer log collection."""
import json
import tempfile
import unittest
from pathlib import Path

from handoff_monitor.transport_adapter import (
    TransferLogCollector, read_transfer_log, extract_transfer_events,
)


def event(stage="sender_dispatch", code="TRANSPORT_ACCEPTED"):
    return {"stage": stage, "code": code, "run_id": "run",
            "handoff_id": "handoff", "artifact_id": "artifact"}


class TransferLogCollectionTests(unittest.TestCase):
    def test_incremental_collection_and_rotation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "events.jsonl"
            first = json.dumps(event()) + "\n"
            second = json.dumps(event("receiver_arrival", "ARRIVAL_OBSERVED")) + "\n"
            log.write_text(first, encoding="utf-8")
            collector = TransferLogCollector({"source": log, "missing": root / "absent.json"})
            result = collector.poll()
            self.assertEqual(len(result["source"]["events"]), 1)
            self.assertEqual(result["missing"]["status"], "NOT_FOUND")
            self.assertEqual(collector.poll()["source"]["events"], [])
            log.write_text(first + second[:-1], encoding="utf-8")
            self.assertEqual(collector.poll()["source"]["status"], "LOG_INCOMPLETE")
            log.write_text(first + second, encoding="utf-8")
            self.assertEqual(collector.poll()["source"]["events"][0]["record_index"], 1)
            log.write_text(second, encoding="utf-8")
            self.assertEqual(collector.poll()["source"]["status"], "LOG_CHANGED")
            replacement = root / "replacement"
            replacement.write_text(second, encoding="utf-8")
            replacement.replace(log)
            result = collector.poll()["source"]
            self.assertTrue(result["rotation_detected"])
            self.assertEqual(result["events"][0]["source_generation"], 1)

    def test_invalid_json_and_limits(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "events.json"
            sources = {"source": log}
            for raw in ('{"a":1,"a":2}', '{"a":1e999}', '[1]', '{"a":NaN}'):
                log.write_text(raw, encoding="utf-8")
                self.assertEqual(read_transfer_log(sources, "source")["status"],
                                 "LOG_CONTENT_INVALID")
            log.write_text(json.dumps([event()]), encoding="utf-8")
            self.assertEqual(read_transfer_log(sources, "source", max_bytes=1)["status"],
                             "LOG_SIZE_LIMIT")
            self.assertEqual(len(read_transfer_log(sources, "source")["records"]), 1)

    def test_extract_candidates_without_authentication(self):
        result = extract_transfer_events([event(), {"body": event()}, {},
                                          event(code="invalid")])
        self.assertEqual(len(result["events"]), 2)
        self.assertEqual(result["ignored_indices"], [2])
        self.assertEqual(result["invalid_indices"], [3])
