"""Feed adapter interface: bytes in, a stream of candidate strings plus parsing statistics out.
Adapters never validate addresses; that is one shared step afterwards."""
import io
from abc import ABC, abstractmethod
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import BinaryIO


class FeedError(Exception):
    """The feed as a whole cannot be used."""


@dataclass
class ParseStats:
    candidates: int = 0
    malformed: int = 0
    skipped: int = 0      # blank and comment lines / empty values
    empty_values: int = 0     # records that exist but carry no indicator: such a feed is NOT empty


class FeedAdapter(ABC):
    options: tuple[str, ...] = ()

    def __init__(self, config: Mapping[str, object] | None = None):
        self.config = dict(config or {})
        unknown = set(self.config) - set(self.options)
        if unknown:
            raise ValueError(f"unknown format option(s): {', '.join(sorted(unknown))}")

    @staticmethod
    def text(stream: BinaryIO) -> io.TextIOWrapper:
        # undecodable bytes become U+FFFD and are then rejected as invalid indicators
        return io.TextIOWrapper(stream, encoding="utf-8-sig", errors="replace", newline="")

    @abstractmethod
    def parse(self, stream: BinaryIO, stats: ParseStats) -> Iterator[str]:
        ...
