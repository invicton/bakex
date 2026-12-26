# SPDX-License-Identifier: Apache-2.0
"""Time spent assessing the target, excluding report rendering and replay."""

from datetime import datetime


def assessment_seconds(start: str, end: str) -> float | None:
    # Some scanners omit the offset on both timestamps. Never assume the
    # renderer's local timezone or combine naive and aware timestamps.
    if "T" not in start or "T" not in end:
        return None
    try:
        delta = datetime.fromisoformat(end) - datetime.fromisoformat(start)
    except (ValueError, TypeError):
        return None
    return delta.total_seconds() if delta.days >= 0 else None


def format_duration(seconds: float | None) -> str:
    if seconds is None:
        return "Unavailable"
    if 0 < seconds < 0.001:
        return "<1 ms"
    minutes, millis = divmod(round(seconds * 1000), 60_000)
    hours, minutes = divmod(minutes, 60)
    prefix = f"{hours}h " if hours else ""
    if minutes or hours:
        prefix += f"{minutes}m "
    return prefix + f"{millis / 1000:g}s"
