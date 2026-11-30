"""Reconcile historical format UNKNOWNs against opt-in validated health checks.

This matrix intentionally does not claim to enumerate the entire Lot 4
benchmark or that every legacy UNKNOWN has been eliminated in its old API.
"""
import hashlib
import struct
import tempfile
import unittest
import wave
import zlib
from pathlib import Path

from handoff_monitor.format_handoff import compare_handoff_with_format_health
from test_lot4_structural_abstentions import load
from test_lot4_csv_structure import run_csv_case
from test_lot4_json_structure import run_json_case
from test_lot4_xlsx_sheets import run_xlsx_case
from test_lot4_png_dimensions import run_png_case, make_png, _chunk
from test_lot4_wav_structure import run_wav_case

OLD_RUNNERS = {
    "csv_invalid_utf8": (run_csv_case, "csv", "INVALID_CSV_UTF8_OR_SYNTAX"),
    "json_invalid_utf8": (run_json_case, "json", "INVALID_JSON_DOCUMENT"),
    "xlsx_corrupt_archive": (run_xlsx_case, "xlsx", "INVALID_XLSX_ARCHIVE"),
    "png_invalid_chunk_crc": (run_png_case, "image", "PNG_CRC_INVALID"),
    "png_truncated_pixel_stream": (run_png_case, "image", "PNG_PIXEL_DATA_TRUNCATED"),
    "wav_truncated_samples": (run_wav_case, "audio", "WAV_TRUNCATED_DATA"),
}


def bytes_for(case, path):
    if case == "csv_invalid_utf8":
        return b"record_id,\xff\n"
    if case == "json_invalid_utf8":
        return b'{"items":[{"id":"\xff"}]}'
    if case == "xlsx_corrupt_archive":
        return b"not an xlsx package"
    if case == "png_invalid_chunk_crc":
        png = make_png(2, 2)
        return png[:29] + bytes([png[29] ^ 1]) + png[30:]
    if case == "png_truncated_pixel_stream":
        ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
        return (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr)
                + _chunk(b"IDAT", zlib.compress(b"\x00\x00\x00"))
                + _chunk(b"IEND", b""))
    if case == "wav_truncated_samples":
        with wave.open(str(path), "wb") as sound:
            sound.setnchannels(1)
            sound.setsampwidth(2)
            sound.setframerate(16000)
            sound.writeframes(b"\0\0" * 16000)
        return path.read_bytes()[:-100]
    raise ValueError("Unknown scenario")


class Group4FormatReconciliationTests(unittest.TestCase):
    def test_six_historical_abstentions_have_typed_diagnostics(self):
        for case, (legacy, kind, expected_code) in OLD_RUNNERS.items():
            with self.subTest(case=case):
                self.assertEqual("UNKNOWN", legacy(case)["verdict"])
                with tempfile.TemporaryDirectory() as folder:
                    left = Path(folder) / "a"
                    right = Path(folder) / "b"
                    raw = bytes_for(case, left)
                    left.write_bytes(raw)
                    right.write_bytes(raw)
                    plan, sent, received = (
                        load("run-plan.json"), load("pass-sent.json"),
                        load("pass-received.json"))
                    for event in (sent, received):
                        artifact = event["artifacts"][0]
                        artifact["kind"] = kind
                        artifact["checks"] = {"exact_bytes": True}
                        artifact["content_sha256"] = hashlib.sha256(raw).hexdigest()
                    result = compare_handoff_with_format_health(
                        plan, sent, received,
                        sender_files={"ART-001": left},
                        receiver_files={"ART-001": right})
                    self.assertEqual("ALERT", result["verdict"])
                    self.assertEqual(expected_code,
                                     result["format_results"]["receiver:ART-001"]["code"])
                    self.assertEqual(expected_code,
                                     result["format_results"]["sender:ART-001"]["code"])


if __name__ == "__main__":
    unittest.main()
