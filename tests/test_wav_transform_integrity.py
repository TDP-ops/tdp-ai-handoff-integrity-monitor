import io
import struct
import unittest
import wave

from handoff_monitor.wav_transform_integrity import compare_wav_replacements


def wav(samples, rate=8000, channels=1):
    buffer = io.BytesIO()
    with wave.open(buffer, "wb") as stream:
        stream.setparams((channels, 2, rate, 0, "NONE", "not compressed"))
        stream.writeframes(struct.pack("<" + "h"*len(samples), *samples))
    return buffer.getvalue()


class WAVTransformIntegrityTests(unittest.TestCase):
    def compare(self, after, permitted=(), replacements=None):
        return compare_wav_replacements(
            before=wav([0, 10, -20]), after=after, required=("sample:0:0",),
            permitted=permitted, replacements=replacements or {"sample:0:0": -5})

    def test_exact_replacement(self):
        self.assertEqual("PASS_SCOPED", self.compare(wav([-5, 10, -20]))["status"])

    def test_missing_and_incorrect(self):
        self.assertEqual(["sample:0:0"], self.compare(wav([0, 10, -20]))["missing_required"])
        self.assertEqual(["sample:0:0"], self.compare(wav([5, 10, -20]))["incorrect"])

    def test_unauthorized_and_optional(self):
        after = wav([-5, 11, -20])
        self.assertEqual(["sample:1:0"], self.compare(after)["unauthorized"])
        self.assertEqual("PASS_SCOPED", self.compare(
            after, permitted=("sample:1:0",),
            replacements={"sample:0:0": -5, "sample:1:0": 11})["status"])

    def test_parameters(self):
        for after in (wav([-5, 10, -20], rate=16000), wav([-5, 10]),
                      wav([-5, 10, -20, 0], channels=2)):
            self.assertEqual("ALERT", self.compare(after)["status"])

    def test_invalid_wav(self):
        for after in (b"invalid", wav([-5, 10, -20])[:-2]):
            self.assertEqual("UNKNOWN", self.compare(after)["status"])
