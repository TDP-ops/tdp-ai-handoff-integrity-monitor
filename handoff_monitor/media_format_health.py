"""Evidence-based PNG and PCM WAV defect checks, no format autodetection.

Corrupt known-format bytes are ALERT; absent evidence, other formats and
unsupported variants are UNKNOWN. Positive results prove only scoped syntax.
"""
import struct
import zlib
from pathlib import Path

MAX_PNG = 8 * 1024 * 1024
MAX_WAV = 16 * 1024 * 1024
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def _report(status, code, **context):
    return {"status": status, "code": code, "stage": "file_format",
            "full_file_fidelity_proven": False, **context}


def _read_bounded(path, maximum):
    try:
        p = Path(path)
        if p.is_symlink() or not p.is_file():
            return None, _report("UNKNOWN", "FILE_NOT_OBSERVABLE")
        if p.stat().st_size > maximum:
            return None, _report("UNKNOWN", "FILE_EXCEEDS_SUPPORTED_SIZE")
        return p.read_bytes(), None
    except (TypeError, ValueError, OSError):
        return None, _report("UNKNOWN", "FILE_NOT_OBSERVABLE")


def check_png_health(file_path):
    raw, problem = _read_bounded(file_path, MAX_PNG)
    if problem:
        return problem
    if not raw.startswith(PNG_SIGNATURE):
        return _report("UNKNOWN", "NOT_OBSERVED_AS_PNG")
    position = len(PNG_SIGNATURE)
    seen_ihdr = seen_iend = seen_idat = False
    ended_idat = False
    stream = bytearray()
    dimensions = None
    while position < len(raw):
        if position + 12 > len(raw):
            return _report("ALERT", "PNG_CHUNK_TRUNCATED", offset=position)
        length = struct.unpack_from(">I", raw, position)[0]
        if length > len(raw) - position - 12:
            return _report("ALERT", "PNG_CHUNK_TRUNCATED", offset=position)
        tag = raw[position + 4:position + 8]
        payload = raw[position + 8:position + 8 + length]
        crc = struct.unpack_from(">I", raw, position + 8 + length)[0]
        if zlib.crc32(tag + payload) != crc:
            return _report("ALERT", "PNG_CRC_INVALID", chunk=tag.decode("latin1"),
                           offset=position)
        if not seen_ihdr and tag != b"IHDR":
            return _report("ALERT", "PNG_IHDR_MISSING_OR_OUT_OF_ORDER")
        if tag == b"IHDR":
            if seen_ihdr or length != 13:
                return _report("ALERT", "PNG_IHDR_INVALID")
            width, height, depth, color, compression, filtering, interlace = (
                struct.unpack(">IIBBBBB", payload))
            if not width or not height or width * height > 4_000_000:
                return _report("ALERT", "PNG_DIMENSIONS_INVALID")
            if compression or filtering or interlace not in (0, 1):
                return _report("ALERT", "PNG_IHDR_INVALID")
            dimensions = (width, height, depth, color, interlace)
            seen_ihdr = True
        elif tag == b"IDAT":
            if ended_idat:
                return _report("ALERT", "PNG_IDAT_OUT_OF_ORDER")
            seen_idat = True
            stream.extend(payload)
        elif tag == b"IEND":
            if length or not seen_idat:
                return _report("ALERT", "PNG_IEND_INVALID")
            if position + 12 != len(raw):
                return _report("ALERT", "PNG_TRAILING_DATA")
            seen_iend = True
            break
        else:
            if seen_idat:
                ended_idat = True
            if tag and tag[0] & 32 == 0:
                return _report("UNKNOWN", "PNG_CRITICAL_CHUNK_UNSUPPORTED",
                               chunk=tag.decode("latin1"))
        position += 12 + length
    if not seen_iend:
        return _report("ALERT", "PNG_IEND_MISSING")
    width, height, depth, color, interlace = dimensions
    if depth != 8 or color not in (2, 6) or interlace:
        return _report("UNKNOWN", "PNG_PIXEL_LAYOUT_UNSUPPORTED")
    expected = height * (1 + width * (3 if color == 2 else 4))
    try:
        decoder = zlib.decompressobj()
        decoded = decoder.decompress(bytes(stream), expected + 1)
        if len(decoded) != expected or not decoder.eof or decoder.unused_data or decoder.unconsumed_tail:
            return _report("ALERT", "PNG_PIXEL_DATA_TRUNCATED")
        if decoder.flush():
            return _report("ALERT", "PNG_PIXEL_DATA_INVALID")
    except zlib.error:
        return _report("ALERT", "PNG_PIXEL_DATA_INVALID")
    row_bytes = 1 + width * (3 if color == 2 else 4)
    if any(decoded[row * row_bytes] > 4 for row in range(height)):
        return _report("ALERT", "PNG_FILTER_INVALID")
    return _report("PASS_SCOPED", "PNG_STRUCTURE_VALID")


def check_wav_health(file_path):
    raw, problem = _read_bounded(file_path, MAX_WAV)
    if problem:
        return problem
    if raw.startswith(b"RIFF") and len(raw) < 12:
        return _report("ALERT", "WAV_HEADER_TRUNCATED")
    if not (raw.startswith(b"RIFF") and raw[8:12] == b"WAVE"):
        return _report("UNKNOWN", "NOT_OBSERVED_AS_RIFF_WAV")
    declared = struct.unpack_from("<I", raw, 4)[0] + 8
    if declared > len(raw):
        return _report("ALERT", "WAV_TRUNCATED_DATA",
                       expected_bytes=declared, observed_bytes=len(raw))
    if declared < len(raw):
        return _report("UNKNOWN", "WAV_TRAILING_BYTES_UNCLASSIFIED")
    position, fmt, data_bytes = 12, None, None
    while position < len(raw):
        if len(raw) - position < 8:
            return _report("ALERT", "WAV_CHUNK_HEADER_TRUNCATED")
        tag = raw[position:position + 4]
        size = struct.unpack_from("<I", raw, position + 4)[0]
        end = position + 8 + size
        if end > declared:
            return _report("ALERT", "WAV_TRUNCATED_DATA",
                           chunk=tag.decode("latin1"), expected_bytes=end,
                           observed_bytes=declared)
        if tag == b"fmt ":
            if fmt is not None or size < 16:
                return _report("ALERT", "WAV_FMT_INVALID")
            fmt = struct.unpack_from("<HHIIHH", raw, position + 8)
        if tag == b"data":
            if data_bytes is not None:
                return _report("UNKNOWN", "WAV_MULTIPLE_DATA_CHUNKS_UNSUPPORTED")
            data_bytes = size
        position = end + (size % 2)
        if position > declared:
            return _report("ALERT", "WAV_PADDING_TRUNCATED")
    if fmt is None or data_bytes is None:
        return _report("ALERT", "WAV_REQUIRED_CHUNK_MISSING")
    codec, channels, rate, byte_rate, alignment, bits = fmt
    if codec != 1:
        return _report("UNKNOWN", "WAV_CODEC_UNSUPPORTED", codec=codec)
    if not channels or not rate or bits not in (8, 16, 24, 32) or not alignment:
        return _report("ALERT", "WAV_PCM_FORMAT_INVALID")
    if alignment != channels * (bits // 8) or byte_rate != rate * alignment:
        return _report("ALERT", "WAV_PCM_FORMAT_INVALID")
    if data_bytes % alignment:
        return _report("ALERT", "WAV_SAMPLE_ALIGNMENT_INVALID")
    return _report("PASS_SCOPED", "WAV_PCM_STRUCTURE_VALID")
