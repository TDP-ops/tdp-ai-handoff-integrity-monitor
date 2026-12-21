import struct
import unittest
import zlib

from handoff_monitor.png_transform_integrity import compare_png_replacements


def png(pixels, width=3, height=3):
    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data)))
    rows = b"".join(b"\x00" + bytes(pixels[y*width*3:(y+1)*width*3])
                    for y in range(height))
    return (b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b""))


class PNGTransformIntegrityTests(unittest.TestCase):
    def compare(self, after, permitted=(), replacements=None):
        return compare_png_replacements(
            before=png([0]*27), after=after, required=("pixel:0:0",),
            permitted=permitted, replacements=replacements or {"pixel:0:0": [1,0,0]})

    def test_exact_replacement(self):
        self.assertEqual("PASS_SCOPED", self.compare(png([1]+[0]*26))["status"])

    def test_missing_and_incorrect(self):
        self.assertEqual(["pixel:0:0"], self.compare(png([0]*27))["missing_required"])
        self.assertEqual(["pixel:0:0"], self.compare(png([2]+[0]*26))["incorrect"])

    def test_unauthorized_and_optional(self):
        after = png([1,0,0,0,1,0]+[0]*21)
        self.assertEqual(["pixel:1:0"], self.compare(after)["unauthorized"])
        self.assertEqual("PASS_SCOPED", self.compare(
            after, permitted=("pixel:1:0",),
            replacements={"pixel:0:0":[1,0,0], "pixel:1:0":[0,1,0]})["status"])

    def test_dimensions(self):
        self.assertEqual("ALERT", self.compare(png([0]*36, width=4))["status"])

    def test_invalid_png(self):
        self.assertEqual("UNKNOWN", self.compare(b"invalid")["status"])
