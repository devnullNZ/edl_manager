from collections.abc import Mapping

from .base import FeedAdapter, FeedError, ParseStats
from .http_csv import CsvAdapter
from .http_json import JsonAdapter
from .http_txt import TxtAdapter

ADAPTERS: dict[str, type[FeedAdapter]] = {"txt": TxtAdapter, "csv": CsvAdapter, "json": JsonAdapter}


def adapter_for(feed_format: str, config: Mapping[str, object] | None = None) -> FeedAdapter:
    try:
        cls = ADAPTERS[feed_format]
    except KeyError:
        raise ValueError(f"unsupported feed format {feed_format!r}") from None
    return cls(config)


__all__ = ["ADAPTERS", "FeedAdapter", "FeedError", "ParseStats", "adapter_for"]
