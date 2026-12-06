"""Varijable okoline. Novi naziv je WATCHPOST_<IME>; stari ESC_<IME> i dalje vrijedi (postojeće instalacije)."""
import os


def env(name, default=None):
    """env("DATA_DIR") čita WATCHPOST_DATA_DIR, pa ESC_DATA_DIR, pa default."""
    for prefix in ("WATCHPOST_", "ESC_"):
        v = os.environ.get(prefix + name)
        if v is not None:
            return v
    return default
