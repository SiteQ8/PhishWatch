"""The scores on the site are the ones the code gives."""

import importlib.util
from pathlib import Path

from phishwatch.config import Config
from phishwatch.core.certstream_monitor import CertStreamMonitor


def load():
    path = Path(__file__).resolve().parent.parent / "scripts" / "sample.py"
    spec = importlib.util.spec_from_file_location("sample", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_site_shows_what_the_code_gives():
    sample = load()
    assert sample.on_page() == sample.build()


def test_the_stream_would_keep_every_name_of_the_site():
    sample = load()
    monitor = CertStreamMonitor(keywords=[*Config.DEFAULT_WATCHLIST, sample.BRAND])
    coded = [name.encode("idna").decode() for name in sample.names()]
    assert len(set(coded)) == 64
    assert [name for name in coded if not monitor._is_interesting(name)] == []
