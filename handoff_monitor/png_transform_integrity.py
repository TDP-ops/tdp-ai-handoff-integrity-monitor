"""Independent comparison of exact RGB pixel replacements."""
import zlib
from .image_structure import png_rgb_pixels


def compare_png_replacements(*, before, after, required, permitted, replacements):
    """Compare aligned RGB8 rasters against verifier-owned expected values.

    Selectors use pixel:x:y, zero-based. Replacements map selectors to
    exact RGB triples. Caller must bind all inputs to verified evidence.
    """
    try:
        w, h, left = png_rgb_pixels(before)
        rw, rh, right = png_rgb_pixels(after)
    except (ValueError, zlib.error, OverflowError):
        return {"status": "UNKNOWN", "code": "PNG_CONTENT_NOT_COMPARABLE"}
    if (w, h) != (rw, rh):
        return {"status": "ALERT", "code": "PNG_DIMENSIONS_CHANGED"}
    required, permitted = set(required), set(permitted)
    allowed = required | permitted
    if set(replacements) != allowed or any(
            not isinstance(rgb, (tuple, list)) or len(rgb) != 3
            or any(type(c) is not int or not 0 <= c <= 255 for c in rgb)
            for rgb in replacements.values()):
        return {"status": "UNKNOWN", "code": "PNG_EXPECTED_VALUES_UNAVAILABLE"}
    observed = set()
    unauthorized, incorrect = [], []
    for i, (a, b) in enumerate(zip(left, right)):
        if a == b:
            continue
        selector = f"pixel:{i % w}:{i // w}"
        observed.add(selector)
        if selector not in allowed:
            unauthorized.append(selector)
        elif tuple(replacements[selector]) != b:
            incorrect.append(selector)
    missing = required - observed
    return {"status": "ALERT" if missing or unauthorized or incorrect else "PASS_SCOPED",
            "code": "PNG_REPLACEMENT_COMPARISON",
            "missing_required": sorted(missing), "unauthorized": unauthorized,
            "incorrect": incorrect, "scope": "aligned_rgb8_pixels"}
