"""The scores on the sample page are the ones the code gives."""

import importlib.util
from pathlib import Path


def load():
    path = Path(__file__).resolve().parent.parent / "scripts" / "sample.py"
    spec = importlib.util.spec_from_file_location("sample", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_page_shows_what_the_code_gives(monkeypatch):
    sample = load()
    assert sample.on_page() == sample.build()
