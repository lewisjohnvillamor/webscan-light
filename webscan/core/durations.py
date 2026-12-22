"""Parse and format the intervals used for scheduled scans."""
from __future__ import annotations

import re

_UNITS = {"w": 604_800, "d": 86_400, "h": 3_600, "m": 60, "s": 1}
_PART = r"([0-9]+(?:\.[0-9]+)?)([wdhms])"
MAX_SECONDS = 10 * 365 * 86_400


def parse_duration(text: str) -> int:
    """Seconds in "90", "30m", "12h", "1.5d", "2w" or "1h30m". Raises ValueError."""
    value = (text or "").strip().lower()
    if re.fullmatch(r"[0-9]+", value):
        seconds = int(value)
    elif re.fullmatch(f"(?:{_PART})+", value):
        seconds = int(sum(float(number) * _UNITS[unit] for number, unit in re.findall(_PART, value)))
    else:
        raise ValueError(f"invalid interval '{text}' (expected e.g. 30m, 12h, 1d or 2w)")
    # The upper bound keeps "now + interval" inside what datetime can represent.
    if not 0 < seconds <= MAX_SECONDS:
        raise ValueError(f"interval '{text}' is out of range (more than 0, at most 10 years)")
    return seconds


def format_duration(seconds: int) -> str:
    """The shortest exact form: 5400 -> "1h30m", 604800 -> "7d"."""
    remaining, parts = int(seconds), []
    for unit in "dhms":
        count, remaining = divmod(remaining, _UNITS[unit])
        if count:
            parts.append(f"{count}{unit}")
    return "".join(parts) or "0s"
