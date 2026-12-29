import csv

from .base import FeedAdapter, FeedError


class CsvAdapter(FeedAdapter):
    """Options: ``has_header`` (default true), ``column`` (header name, or 0-based index),
    ``delimiter`` (default ","). Lines starting with ``#`` are comments."""

    options = ("has_header", "column", "delimiter")

    def __init__(self, config=None):
        super().__init__(config)
        self.has_header = self.config.get("has_header", True)
        self.column = self.config.get("column", 0)
        self.delimiter = self.config.get("delimiter", ",")
        if not isinstance(self.has_header, bool):
            raise ValueError("has_header must be true or false")
        if not isinstance(self.delimiter, str) or len(self.delimiter) != 1 or self.delimiter in '"\r\n':
            raise ValueError("delimiter must be one character")
        if isinstance(self.column, bool) or not isinstance(self.column, (int, str)) \
                or (isinstance(self.column, int) and self.column < 0) or self.column == "":
            raise ValueError("column must be a header name or a 0-based index")
        if isinstance(self.column, str) and not self.has_header:
            if not self.column.isdigit():
                raise ValueError("a file without a header needs a numeric column index")
            self.column = int(self.column)

    def parse(self, stream, stats):
        lines = (ln for ln in self.text(stream) if not ln.lstrip().startswith("#"))
        reader = csv.reader(lines, delimiter=self.delimiter, strict=True, skipinitialspace=True)
        index = None if self.has_header else self.column
        while True:
            try:
                row = next(reader)
            except StopIteration:
                return
            except csv.Error as exc:
                if "unexpected end of data" in str(exc):     # an open quote swallowed the rest of the file
                    raise FeedError("malformed CSV: unterminated quoted field") from None
                stats.malformed += 1
                continue
            if not any(cell.strip() for cell in row):
                stats.skipped += 1
                continue
            if index is None:
                index = self._index([c.strip() for c in row])
                continue
            if index >= len(row):
                stats.malformed += 1
                continue
            value = row[index].strip()
            if value:
                stats.candidates += 1
                yield value
            else:
                stats.skipped += 1
                stats.empty_values += 1

    def _index(self, header: list[str]) -> int:
        if isinstance(self.column, str):
            if self.column in header:
                return header.index(self.column)
            if not self.column.isdigit():
                raise FeedError(f"CSV header has no column named {self.column!r}")
        index = int(self.column)
        if index >= len(header):
            raise FeedError(f"CSV header has no column {index}")
        return index
