import json

from .base import FeedAdapter, FeedError

_MISSING = object()


def _walk(node, path: str):
    for key in path.split("."):
        if not isinstance(node, dict) or key not in node:
            return _MISSING
        node = node[key]
    return node


class JsonAdapter(FeedAdapter):
    """Options: ``path`` (dot-separated keys leading to the array; empty = top level) and ``field``
    (dot-separated key inside each object; empty = the array holds strings)."""

    options = ("path", "field")

    def __init__(self, config=None):
        super().__init__(config)
        self.path = self.config.get("path") or ""
        self.field = self.config.get("field") or ""
        if not isinstance(self.path, str) or not isinstance(self.field, str):
            raise ValueError("path and field must be text")

    def parse(self, stream, stats):
        try:
            data = json.load(self.text(stream))
        except (ValueError, RecursionError):
            raise FeedError("malformed JSON") from None
        if self.path:
            data = _walk(data, self.path)
            if data is _MISSING:
                raise FeedError(f"JSON path {self.path!r} not found")
        if not isinstance(data, list):
            raise FeedError("unsupported JSON structure: expected an array"
                            + ("" if self.path else " at the top level (or configure a path)"))
        if data and not self.field and all(isinstance(x, dict) for x in data):
            raise FeedError("unsupported JSON structure: the array holds objects; configure the field name")
        for item in data:
            value = (_walk(item, self.field) if isinstance(item, dict) else _MISSING) if self.field else item
            if not isinstance(value, str):
                stats.malformed += 1
            elif value.strip():
                stats.candidates += 1
                yield value.strip()
            else:
                stats.skipped += 1
                stats.empty_values += 1
