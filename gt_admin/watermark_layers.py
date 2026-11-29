"""Coarse backend two-layer character splitting for segmented SVG watermarks."""
import secrets

_RNG = secrets.SystemRandom()


def split_text_two_layers(text):
    """Split text into two disjoint randomized indexed-character layers.

    Returns {"v": 1, "len": n, "layers": [[[idx, ch], ...], [[idx, ch], ...]]}
    without modifying any original API response field.
    """
    value = "" if text is None else str(text)
    chars = list(value)
    length = len(chars)
    if length == 0:
        return {"v": 1, "len": 0, "layers": [[], []]}
    if length == 1:
        side = _RNG.randrange(2)
        layers = [[], []]
        layers[side].append([0, chars[0]])
        return {"v": 1, "len": 1, "layers": layers}

    bits = [_RNG.randrange(2) for _ in range(length)]
    if all(bit == bits[0] for bit in bits):
        flip = _RNG.randrange(length)
        bits[flip] ^= 1

    layers = [[], []]
    for index, (char, side) in enumerate(zip(chars, bits)):
        layers[side].append([index, char])
    return {"v": 1, "len": length, "layers": layers}


def split_fields(mapping, keys):
    """Build a dictionary of 2-layer payloads for populated stringable keys."""
    if not isinstance(mapping, dict):
        return {}
    result = {}
    for key in keys:
        value = mapping.get(key)
        if value is not None and str(value) != "":
            result[key] = split_text_two_layers(str(value))
    return result
