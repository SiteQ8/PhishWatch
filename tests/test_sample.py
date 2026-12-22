"""The scores on the sample page are the ones the code gives."""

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


def test_page_shows_what_the_code_gives(monkeypatch):
    sample = load()
    assert sample.on_page() == sample.build()


def test_the_stream_would_keep_every_name_of_the_sample():
    monitor = CertStreamMonitor(keywords=Config.DEFAULT_WATCHLIST)
    assert [name for name, _ in load().NAMES if not monitor._is_interesting(name)] == []
