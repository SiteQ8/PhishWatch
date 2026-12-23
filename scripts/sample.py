"""Works out the scores the site shows: one invented brand, and every name its words can make.

Run it after a change to the scoring:  python scripts/sample.py
It writes docs/names.js. The DNS step is switched off, so no name is looked up.
"""
import json
import socket
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from phishwatch.core.domain_analyzer import DomainAnalyzer  # noqa: E402
from phishwatch.core.ics_iot_detector import ICSIoTDetector  # noqa: E402
from phishwatch.core.threat_classifier import ThreatClassifier  # noqa: E402

BRAND = "dazza"                    # there is no such company
FALSE = "d\u0430zza"               # the same word with a Cyrillic letter
WORDS = ["secure", "login", "verify", "account", "scada"]
ENDING = ".example"                # reserved, so none of these names can be registered

PAGE = ROOT / "docs" / "names.js"
START = "window.NAMES = "


def _offline(*_args, **_kwargs):
    raise socket.gaierror("switched off for the sample")


def names():
    """Name number i holds the false letter when bit 0 is set, and word n when bit n + 1 is."""
    for i in range(2 ** (len(WORDS) + 1)):
        words = [w for n, w in enumerate(WORDS) if i >> (n + 1) & 1]
        yield "-".join([FALSE if i & 1 else BRAND, *words]) + ENDING


def build():
    socket.gethostbyname = _offline
    analyzer, classifier, detector = DomainAnalyzer([BRAND]), ThreatClassifier(), ICSIoTDetector()
    rows = []
    for name in names():
        coded = name.encode("idna").decode()   # the form a certificate log holds
        analysis, ics = analyzer.analyze(coded), detector.analyze(coded)
        score = classifier.calculate_risk(coded, analysis, ics)
        parts = classifier.parts(coded, analysis, ics)
        rows.append([coded, score, classifier.classify(score).lower(), ics.risk_multiplier,
                     *(round(parts[k], 2) for k in classifier.WEIGHTS)])
    return {"brand": BRAND, "words": WORDS, "ending": ENDING,
            "parts": list(classifier.WEIGHTS), "names": rows}


def on_page():
    text = PAGE.read_text(encoding="utf-8")
    return json.loads(text[text.index(START) + len(START):].rstrip().rstrip(";"))


if __name__ == "__main__":
    sample = build()
    rows = ",\n".join(json.dumps(r, separators=(",", ":")) for r in sample.pop("names"))
    head = json.dumps(sample, separators=(",", ":"))[:-1]
    PAGE.write_text(
        "// Written by scripts/sample.py: an invented brand, names that do not exist, "
        "and the scores PhishWatch gives them.\n"
        f'{START}{head},"names":[\n{rows}\n]}};\n', encoding="utf-8")
    print(f"{len(build()['names'])} names written to {PAGE.relative_to(ROOT)}")
