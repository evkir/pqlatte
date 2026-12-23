"""Text from a target, a library or a saved report, made safe to show.

Escape sequences can clear a terminal, recolour it or rewrite earlier lines, and
direction marks can reorder what a reader sees.
"""

import unicodedata

_HIDDEN = frozenset({"Cc", "Cf", "Cs", "Zl", "Zp"})


def visible(value: object, keep: str = "") -> str:
    """``value`` with every control and formatting character spelled out, except ``keep``."""
    return "".join(
        c if c in keep or unicodedata.category(c) not in _HIDDEN else f"\\u{{{ord(c):04x}}}"
        for c in str(value)
    )
