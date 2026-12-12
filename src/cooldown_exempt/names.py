import re

_NORM = re.compile(r"[-_.]+")


def normalize(name: str) -> str:
    """PEP 503 normalisation."""
    return _NORM.sub("-", name).lower()
