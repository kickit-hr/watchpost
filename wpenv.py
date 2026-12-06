"""Environment variables. The name is WATCHPOST_<NAME>; the old ESC_<NAME> is still accepted (existing installations)."""
import os


def env(name, default=None):
    """env("DATA_DIR") reads WATCHPOST_DATA_DIR, then ESC_DATA_DIR, then the default."""
    for prefix in ("WATCHPOST_", "ESC_"):
        v = os.environ.get(prefix + name)
        if v is not None:
            return v
    return default
