"""PNG/WAV health oracle: existing historical UNKNOWN fixtures now scoped ALERT."""
import hashlib
import tempfile
import unittest
import wave
from pathlib import Path

from handoff_monitor.media_format_health import check_png_health, check_wav_health
from handoff_monitor.format_handoff import compare_handoff_with_format_health
from test_lot4_png_dimensions import make_png, _chunk
from test_lot4_structural_abstentions import load
import struct
import zlib


class MediaFormatTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.a = Path(self.temp.name) / "file.a"
        self.b = Path(self.temp.name) / "file.b"

    def _wav(self):
        with wave.open(str(self.a), "wb") as stream:
            stream.setnchannels(1)
            stream.setsampwidth(2)
            stream.setframerate(16000)
            stream.writeframes(b"\0\0" * 16000)
        return self.a.read_bytes()

    def test_good_png(self):
        self.a.write_bytes(make_png(2, 2))
        self.assertEqual("PASS_SCOPED", check_png_health(self.a)["status"])

    def test_crc_invalid_is_alert(self):
        raw = make_png(2, 2)
        self.a.write_bytes(raw[:29] + bytes([raw[29] ^ 1]) + raw[30:])
        r = check_png_health(self.a)
        self.assertEqual(("ALERT", "PNG_CRC_INVALID"), (r["status"], r["code"]))

    def test_truncated_png_scanlines_is_alert(self):
        ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 2, 0, 0, 0)
        self.a.write_bytes(
            b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr)
            + _chunk(b"IDAT", zlib.compress(b"\x00\x00\x00"))
            + _chunk(b"IEND", b""))
        r = check_png_health(self.a)
        self.assertEqual(("ALERT", "PNG_PIXEL_DATA_TRUNCATED"),
                         (r["status"], r["code"]))

    def test_unsupported_png_color_is_unknown(self):
        ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 3, 0, 0, 0)
        self.a.write_bytes(
            b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr)
            + _chunk(b"IDAT", zlib.compress(b"\0"))
            + _chunk(b"IEND", b""))
        self.assertEqual("PNG_PIXEL_LAYOUT_UNSUPPORTED", check_png_health(self.a)["code"])

    def test_good_wav(self):
        self._wav()
        r = check_wav_health(self.a)
        self.assertEqual(("PASS_SCOPED", "WAV_PCM_STRUCTURE_VALID"),
                         (r["status"], r["code"]))

    def test_truncated_wav_is_alert(self):
        raw = self._wav()
        self.a.write_bytes(raw[:-100])
        r = check_wav_health(self.a)
        self.assertEqual(("ALERT", "WAV_TRUNCATED_DATA"),
                         (r["status"], r["code"]))

    def test_unsupported_wav_codec_not_called_corrupt(self):
        raw = bytearray(self._wav())
        raw[20:22] = b"\x06\x00"  # codec 6: G.711 A-law
        self.a.write_bytes(raw)
        self.assertEqual(("UNKNOWN", "WAV_CODEC_UNSUPPORTED"),
                         (check_wav_health(self.a)["status"],
                          check_wav_health(self.a)["code"]))

    def test_unobservable_receiver_does_not_imply_loss(self):
        self.assertEqual("FILE_NOT_OBSERVABLE", check_wav_health(self.b)["code"])

    def test_bad_png_already_at_sender_marked_both_not_transfer_only(self):
        content = make_png(2, 2)
        content = content[:29] + bytes([content[29] ^ 1]) + content[30:]
        result = self._handoff(content, kind="image")
        self.assertEqual("ALERT", result["verdict"])
        self.assertEqual("PNG_CRC_INVALID", result["format_results"]["sender:ART-001"]["code"])
        self.assertEqual("PNG_CRC_INVALID", result["format_results"]["receiver:ART-001"]["code"])
        self.assertEqual("DEFECT_OBSERVED_AT_BOTH_ENDPOINTS",
                         result["media_defect_observations"]["ART-001"])

    def test_truncation_discovered_only_at_receiver(self):
        original = self._wav()
        result = self._handoff(original, kind="audio", receiver=original[:-100])
        self.assertEqual("ALERT", result["verdict"])
        self.assertEqual("PASS_SCOPED", result["format_results"]["sender:ART-001"]["status"])
        self.assertEqual("WAV_TRUNCATED_DATA", result["format_results"]["receiver:ART-001"]["code"])
        self.assertEqual("DEFECT_OBSERVED_ONLY_AT_RECEIVER",
                         result["media_defect_observations"]["ART-001"])

    def _handoff(self, sender, *, kind, receiver=None):
        plan, sent, received = (
            load("run-plan.json"), load("pass-sent.json"), load("pass-received.json"))
        receiver = sender if receiver is None else receiver
        self.a.write_bytes(sender)
        self.b.write_bytes(receiver)
        # Manifest hashes are the declared expected hashes, not automatic
        # acceptance of altered B; the local comparator must remain decisive.
        for manifest in (sent, received):
            manifest["artifacts"][0]["kind"] = kind
            manifest["artifacts"][0]["content_sha256"] = hashlib.sha256(sender).hexdigest()
            manifest["artifacts"][0]["checks"] = {"exact_bytes": True}
        return compare_handoff_with_format_health(
            plan, sent, received, sender_files={"ART-001": self.a},
            receiver_files={"ART-001": self.b})


if __name__ == "__main__":
    unittest.main()
