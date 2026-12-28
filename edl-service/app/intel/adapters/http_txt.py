from .base import FeedAdapter


class TxtAdapter(FeedAdapter):
    """One address or CIDR per line; ``#`` starts a comment."""

    def parse(self, stream, stats):
        for line in self.text(stream):
            value = line.split("#", 1)[0].strip()
            if value:
                stats.candidates += 1
                yield value
            else:
                stats.skipped += 1
