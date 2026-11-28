"""Stable application exception types for library and CLI callers."""


class SealWatchError(Exception):
    """Base class for predictable SealWatch failures."""


class UsageError(SealWatchError):
    """A command-line invocation is malformed."""


class IntegrityError(SealWatchError):
    """Stored or observed integrity evidence failed validation."""

    def __init__(self, code: str, message: str):
        self.code = code
        super().__init__(message)


class StoreError(SealWatchError):
    """State storage is unavailable or unsafe."""


class ScanError(SealWatchError):
    """A scan could not complete safely."""
