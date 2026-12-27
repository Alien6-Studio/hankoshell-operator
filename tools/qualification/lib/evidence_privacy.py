"""Conservative JWT detection/redaction for private qualification evidence.

Consume maximal components once. Searching an unanchored, multi-component JWT
regex repeatedly can backtrack quadratically on long attacker-controlled runs.
These functions recognize credential-shaped text; they never validate a token.
"""

import re

_RUN = re.compile(r"[\w-]+(?:\.[\w-]+)*")


def _header_start(component, json_header):
    """Return where a credential header starts in a component, or None."""
    if not json_header:
        return 0 if len(component) >= 12 else None
    marker = component.find("eyJ")
    return marker if 0 <= marker < len(component) - 3 else None


def jwt_spans(text, *, json_header=True):
    """Yield nonoverlapping candidate spans with linear input traversal.

    A header may start inside its component. Diagnostic redaction may also mask
    any header of at least twelve characters, including non-JSON headers.
    """
    for run in _RUN.finditer(text):
        components, offset, index = run.group().split("."), run.start(), 0
        while index + 2 < len(components):
            header = _header_start(components[index], json_header)
            size = 1 if header is None else 3
            length = sum(len(part) + 1 for part in components[index:index + size])
            if header is not None:
                yield offset + header, offset + length - 1
            offset, index = offset + length, index + size


def contains_jwt(text):
    return next(jwt_spans(text), None) is not None


def redact_jwts(text, *, json_header=True):
    parts, previous_end = [], 0
    for start, end in jwt_spans(text, json_header=json_header):
        parts.extend((text[previous_end:start], "[REDACTED JWT]"))
        previous_end = end
    parts.append(text[previous_end:])
    return "".join(parts)
