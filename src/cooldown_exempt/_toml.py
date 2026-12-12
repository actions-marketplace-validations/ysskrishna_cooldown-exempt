"""tomllib on Python 3.11+, tomli before that."""
from pathlib import Path

from .errors import ConfigError

try:  # pragma: no cover - exercised on 3.11+
    import tomllib as _toml
except ModuleNotFoundError:  # pragma: no cover - exercised on 3.9 / 3.10
    import tomli as _toml  # type: ignore[no-redef]


def load_toml(path):
    path = Path(path)
    try:
        with open(path, "rb") as fh:
            return _toml.load(fh)
    except FileNotFoundError:
        raise ConfigError("file not found: %s" % path) from None
    except IsADirectoryError:
        raise ConfigError("not a file: %s" % path) from None
    except _toml.TOMLDecodeError as exc:
        raise ConfigError("%s is not valid TOML: %s" % (path, exc)) from None
    except OSError as exc:
        raise ConfigError("cannot read %s: %s" % (path, exc)) from None
