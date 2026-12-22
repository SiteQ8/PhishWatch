"""Puts the made up names of the sample page into docs/index.html, with the scores this code gives them.

Run it after a change to the scoring:  python scripts/sample.py
The DNS step is switched off, so no name is looked up.
"""
import json
import re
import socket
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from phishwatch.core.domain_analyzer import DomainAnalyzer  # noqa: E402
from phishwatch.core.ics_iot_detector import ICSIoTDetector  # noqa: E402
from phishwatch.core.threat_classifier import ThreatClassifier  # noqa: E402

# name, and the feed it would have come from
NAMES = [
    ("siemens-modbus-firmware-update-portal.tk", "CertStream"),
    ("schneider-electric-firmware-update-login.top", "CertStream"),
    ("honeywell-triconex-license-activation-login.xyz", "openSquat"),
    ("abb-substation-remote-access-portal.click", "CertStream"),
    ("yokogawa-centum-vpn-gateway.top", "CertStream"),
    ("rockwell-factorytalk-license-portal.xyz", "CertStream"),
    ("omron-plc-firmware-patch.buzz", "openSquat"),
    ("emerson-deltav-support-login.icu", "CertStream"),
    ("paypal-secure-login-verify-account.tk", "CertStream"),
    ("microsoft-account-verify-password-reset.xyz", "CertStream"),
    ("okta-login-auth-reset-password.ga", "openSquat"),
    ("apple-support-account-verify-update.click", "CertStream"),
    ("whatsapp-verify-login-update.xyz", "CertStream"),
    ("mqtt-gateway-firmware-update.top", "CertStream"),
    ("amazon-account-suspend-verify.top", "openSquat"),
    ("scada-hmi-remote-access-login.xyz", "CertStream"),
    ("linkedin-login-verify-account.rest", "CertStream"),
    ("github-account-verify-login.icu", "CertStream"),
    ("salesforce-login-auth-verify.click", "openSquat"),
    ("google-account-login-alert.top", "CertStream"),
]


def _offline(*_args, **_kwargs):
    raise socket.gaierror("switched off for the sample")


def build():
    socket.gethostbyname = _offline
    analyzer, classifier, detector = DomainAnalyzer(), ThreatClassifier(), ICSIoTDetector()
    rows = []
    for domain, source in NAMES:
        analysis = analyzer.analyze(domain)
        ics = detector.analyze(domain)
        score = classifier.calculate_risk(domain, analysis, ics)
        parts = {
            "similarity": classifier._score_similarity(analysis),
            "registration": classifier._score_registration(analysis),
            "patterns": classifier._score_patterns(analysis),
            "tld": classifier._score_tld(domain),
            "ics_targeting": 80.0 if ics.is_ics_targeted else 0.0,
            "dns": classifier._score_dns(analysis),
            "geo": classifier._score_geo(analysis),
            "entropy": classifier._score_entropy(analysis),
            "homograph": classifier._score_homograph(analysis),
        }
        rows.append({
            "domain": domain,
            "source": source,
            "score": score,
            "level": classifier.classify(score).lower(),
            "target": analysis["similarity"]["target"],
            "parts": {k: round(v * classifier.WEIGHTS[k], 1) for k, v in parts.items()},
            "multiplier": ics.risk_multiplier,
            "found": [f.replace("Suspicious keyword: ", "").replace("Suspicious TLD: ", "") for f in analysis["risk_factors"]],
            "industrial": {
                "category": ics.category.value,
                "sector": ics.sector,
                "words": ics.matched_vendors + ics.matched_protocols + ics.matched_terms,
                "techniques": sorted(ics.mitre_techniques),
            } if ics.is_ics_targeted else None,
        })
    rows.sort(key=lambda r: -r["score"])
    return {"weights": classifier.WEIGHTS, "names": rows}


PAGE = ROOT / "docs" / "index.html"
BLOCK = re.compile(r'(<script type="application/json" id="sample">)(.*?)(</script>)', re.S)


def on_page():
    return json.loads(BLOCK.search(PAGE.read_text(encoding="utf-8")).group(2))


if __name__ == "__main__":
    sample = build()
    rows = ",\n".join(json.dumps(r, separators=(",", ":")) for r in sample["names"])
    text = '{"weights":' + json.dumps(sample["weights"]) + ',"names":[\n' + rows + "\n]}"
    page = PAGE.read_text(encoding="utf-8")
    PAGE.write_text(BLOCK.sub(lambda m: m.group(1) + text + m.group(3), page), encoding="utf-8")
    print(f"{len(sample['names'])} names written to {PAGE.relative_to(ROOT)}")
