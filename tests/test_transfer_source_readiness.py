"""Source readiness checks; no transfer verdict is inferred."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from handoff_monitor import inspect_transfer_sources
from handoff_monitor.transport_adapter import open_transfer_log


class TransferSourceTests(unittest.TestCase):
    def test_readiness_and_read_only(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / "events.jsonl"
            log.write_bytes(b'{}\n')
            unsupported = root / "events.txt"
            unsupported.touch()
            sources = {"log": log, "missing": root / "missing.json",
                       "unsupported": unsupported, "directory": root}
            results = inspect_transfer_sources(sources)
            self.assertEqual(results["log"], {
                "status": "READY", "retryable": False, "format": "JSON_LINES"})
            self.assertEqual(results["missing"]["status"], "NOT_FOUND")
            self.assertEqual(results["unsupported"]["status"], "FORMAT_UNSUPPORTED")
            self.assertEqual(results["directory"]["status"], "UNSUPPORTED_PATH")
            with open_transfer_log(sources, "log") as stream:
                self.assertFalse(stream.writable())
                self.assertEqual(stream.read(), b'{}\n')
            self.assertEqual(log.read_bytes(), b'{}\n')

    def test_access_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "events.json"
            log.touch()
            with patch("handoff_monitor.transport_adapter.os.open",
                       side_effect=PermissionError()):
                result = inspect_transfer_sources({"log": log})["log"]
            self.assertEqual(result["status"], "ACCESS_DENIED")
            self.assertFalse(result["retryable"])

    def test_interruption(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "events.json"
            log.touch()
            with patch("handoff_monitor.transport_adapter.os.open",
                       side_effect=InterruptedError()):
                result = inspect_transfer_sources({"log": log})["log"]
            self.assertEqual(result["status"], "SOURCE_INTERRUPTED")
            self.assertTrue(result["retryable"])
