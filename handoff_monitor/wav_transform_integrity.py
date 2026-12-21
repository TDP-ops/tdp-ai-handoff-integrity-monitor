"""Independent comparison of aligned PCM WAV sample replacements."""
import io
import wave


def _samples(raw):
    if len(raw) > 16 * 1024 * 1024:
        raise ValueError("WAV exceeds bounded parser size")
    with wave.open(io.BytesIO(raw), "rb") as stream:
        channels, width, rate, count = (stream.getnchannels(), stream.getsampwidth(),
                                       stream.getframerate(), stream.getnframes())
        if stream.getcomptype() != "NONE" or width not in (1, 2, 3, 4):
            raise ValueError("Unsupported WAV encoding")
        data = stream.readframes(count)
        if len(data) != count * channels * width:
            raise ValueError("Truncated WAV")
    return (channels, width, rate, count), data


def compare_wav_replacements(*, before, after, required, permitted, replacements):
    """Selectors sample:frame:channel (zero-based); exact PCM integer values.

    Eight-bit samples are unsigned, other widths signed little-endian.
    Scope excludes non-audio metadata and container serialization.
    """
    try:
        params, left = _samples(before)
        other, right = _samples(after)
    except (ValueError, EOFError, wave.Error, OverflowError):
        return {"status": "UNKNOWN", "code": "WAV_CONTENT_NOT_COMPARABLE"}
    if params != other:
        return {"status": "ALERT", "code": "WAV_PARAMETERS_CHANGED"}
    channels, width, _, count = params
    required, permitted = set(required), set(permitted)
    allowed = required | permitted
    low = 0 if width == 1 else -(1 << (width*8-1))
    high = 255 if width == 1 else (1 << (width*8-1))-1
    if set(replacements) != allowed or any(
            type(v) is not int or not low <= v <= high
            for v in replacements.values()):
        return {"status": "UNKNOWN", "code": "WAV_EXPECTED_VALUES_UNAVAILABLE"}
    observed, unauthorized, incorrect = set(), [], []
    for i in range(count * channels):
        offset = i * width
        a, b = left[offset:offset+width], right[offset:offset+width]
        if a == b:
            continue
        selector = f"sample:{i // channels}:{i % channels}"
        observed.add(selector)
        if selector not in allowed:
            unauthorized.append(selector)
        elif int.from_bytes(b, "little", signed=width != 1) != replacements[selector]:
            incorrect.append(selector)
    missing = required - observed
    return {"status": "ALERT" if missing or unauthorized or incorrect else "PASS_SCOPED",
            "code": "WAV_REPLACEMENT_COMPARISON",
            "missing_required": sorted(missing), "unauthorized": unauthorized,
            "incorrect": incorrect, "scope": "aligned_pcm_samples"}
