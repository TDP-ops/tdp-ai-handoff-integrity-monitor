"""Verify explicit protected CSV columns and JSON object members."""
import csv
from .pdf_transform_integrity import _observe as _pdf_observe
from .docx_transform_integrity import _observe as _docx_observe
import sqlite3
from .sqlite_transform_integrity import _observe as _sqlite_observe
import re
import wave
import zlib
import zipfile
from xml.etree import ElementTree as ET
from .xlsx_transform_integrity import _observations
from .image_structure import png_rgb_pixels
from .wav_transform_integrity import _samples
from .csv_transform_integrity import _rows
from .json_transform_integrity import _parse, _diff


def _member(root, pointer):
    if not pointer.startswith("/"):
        raise ValueError("Invalid pointer")
    import re
    for token in pointer[1:].split("/"):
        if re.search(r"~(?![01])", token):
            raise ValueError("Invalid pointer escape")
        token = token.replace("~1", "/").replace("~0", "~")
        if isinstance(root, dict):
            root = root[token]
        elif isinstance(root, list) and re.fullmatch(r"0|[1-9][0-9]*", token):
            root = root[int(token)]
        else:
            raise KeyError(pointer)
    return root


def verify_protected_members(fmt, before, after, protected):
    try:
        if fmt == "csv":
            left, right = _rows(before), _rows(after)
            def value(rows, key):
                if key not in rows[0]:
                    raise KeyError(key)
                i = rows[0].index(key)
                return [row[i] for row in rows[1:]]
        elif fmt == "json":
            left, right = _parse(before), _parse(after)
            value = _member
        elif fmt == "png":
            left, right = png_rgb_pixels(before), png_rgb_pixels(after)
            def value(raster, key):
                if not re.fullmatch(r"pixel:(0|[1-9][0-9]*):(0|[1-9][0-9]*)", key):
                    raise ValueError("Invalid pixel selector")
                x, y = map(int, key.split(":")[1:])
                w, h, pixels = raster
                if x >= w or y >= h:
                    raise KeyError(key)
                return list(pixels[y*w+x])
        elif fmt == "wav":
            left, right = _samples(before), _samples(after)
            def value(audio, key):
                if not re.fullmatch(r"sample:(0|[1-9][0-9]*):(0|[1-9][0-9]*)", key):
                    raise ValueError("Invalid sample selector")
                frame, channel = map(int, key.split(":")[1:])
                (channels, width, rate, count), data = audio
                if frame >= count or channel >= channels:
                    raise KeyError(key)
                offset = (frame*channels+channel)*width
                return [width, rate, data[offset:offset+width].hex()]
        elif fmt == "xlsx":
            _, left = _observations(before)
            _, right = _observations(after)
            def value(cells, key):
                return cells[key]
        elif fmt == "sqlite":
            _, left = _sqlite_observe(before)
            _, right = _sqlite_observe(after)
            def value(rows, key):
                return rows[key]
        elif fmt == "docx":
            _, left = _docx_observe(before)
            _, right = _docx_observe(after)
            def value(nodes, key):
                return nodes[key]
        elif fmt == "pdf":
            left, right = _pdf_observe(before), _pdf_observe(after)
            def value(observation, key):
                _, fixed, streams = observation
                if key in streams:
                    return ["stream", fixed[key].hex(), streams[key]]
                return ["object", fixed[key].hex()]
        else:
            raise ValueError("Unsupported protection format")
        absent, changed = [], []
        for key in protected:
            try:
                a = value(left, key)
            except (KeyError, IndexError):
                absent.append(key)
                continue
            try:
                b = value(right, key)
            except (KeyError, IndexError):
                changed.append(key)
                continue
            removed, modified, added = [], [], []
            _diff(a, b, "", removed, modified, added)
            if removed or modified or added:
                changed.append(key)
        return {"status": "ALERT" if absent or changed else "VERIFIED",
                "code": "PROTECTED_MEMBER_COMPARISON",
                "protected_missing_source": sorted(absent),
                "protected_changed": sorted(changed)}
    except (ValueError, UnicodeError, csv.Error, RecursionError, ArithmeticError, wave.Error, EOFError, zlib.error,
            ET.ParseError, zipfile.BadZipFile, RuntimeError, sqlite3.Error, AttributeError, TypeError):
        return {"status": "UNKNOWN", "code": "PROTECTED_MEMBERS_NOT_COMPARABLE"}
