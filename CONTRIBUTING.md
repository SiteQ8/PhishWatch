# Contributing

```bash
git clone https://github.com/SiteQ8/PhishWatch.git
cd PhishWatch
python -m venv venv && source venv/bin/activate
pip install -e ".[dev]"
pytest
ruff check phishwatch/ tests/
```

- Add a test with every change to the scoring, then run `python scripts/sample.py` so the sample page follows.
- Names in tests and samples are made up. Never add a name that belongs to someone, and never add a test that looks one up.
- The most useful additions are industrial vendors and protocols that are missing from `phishwatch/config.py`, with the MITRE ATT&CK for ICS technique they point to.
