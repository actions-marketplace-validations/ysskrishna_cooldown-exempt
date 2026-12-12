"""Exception types. The CLI maps these to exit codes (see cli.py)."""


class CooldownExemptError(Exception):
    """Base class."""


class ConfigError(CooldownExemptError):
    """Bad user input: unreadable files, unparseable durations or timestamps. Exit code 2."""


class NetworkError(CooldownExemptError):
    """OSV / PyPI could not be reached or returned garbage. Exit code 3."""

    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status
