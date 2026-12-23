"""
Threat Classifier v2
Multi-factor risk scoring with ICS/IoT/OT awareness.
Maps findings to MITRE ATT&CK for ICS framework.
"""

import logging
from datetime import datetime, timezone
from typing import Dict, List, Optional

from phishwatch.config import Config

logger = logging.getLogger(__name__)


class ThreatClassifier:
    """Risk scoring and classification engine."""

    # The points a part can give. Every part can reach its own, so together they reach 100.
    WEIGHTS = {
        "similarity": 35,
        "patterns": 25,
        "tld": 15,
        "homograph": 15,
        "entropy": 5,
        "dns": 5,
    }

    def __init__(self, config: Optional[Config] = None):
        cfg = config or Config()
        self.tlds = cfg.SUSPICIOUS_TLDS
        self.levels = [
            (cfg.CRITICAL_THRESHOLD, "CRITICAL"),
            (cfg.HIGH_THRESHOLD, "HIGH"),
            (cfg.MEDIUM_THRESHOLD, "MEDIUM"),
            (min(30, cfg.MEDIUM_THRESHOLD), "LOW"),
        ]

    def parts(
        self,
        domain: str,
        analysis: Dict,
        ics_detection: Optional[object] = None,
    ) -> Dict[str, float]:
        """The points each part gives this name."""
        share = {
            "similarity": self._score_similarity(analysis),
            "patterns": self._score_patterns(analysis),
            "tld": self._score_tld(domain),
            "homograph": self._score_homograph(analysis),
            "entropy": self._score_entropy(analysis),
            "dns": self._score_dns(analysis),
        }
        if getattr(ics_detection, "is_ics_targeted", False):
            # modbus or scada in a name is a target too, though no brand is imitated
            share["similarity"] = max(share["similarity"], 40.0)
        return {k: share[k] * self.WEIGHTS[k] / 100 for k in self.WEIGHTS}

    def calculate_risk(
        self,
        domain: str,
        analysis: Dict,
        ics_detection: Optional[object] = None,
    ) -> int:
        """
        Score from 0 to 100: the sum of the parts, times the multiplier of an
        industrial name.
        """
        parts = self.parts(domain, analysis, ics_detection)
        base = sum(parts.values())
        multiplier = 1.0
        if getattr(ics_detection, "is_ics_targeted", False):
            multiplier = getattr(ics_detection, "risk_multiplier", 1.3)

        final = min(100, max(0, int(round(base * multiplier, 6))))

        logger.debug("Risk for %s: parts=%s base=%.1f mult=%.2f final=%d",
                     domain, parts, base, multiplier, final)
        return final

    # ── Component scorers, each from 0 to 100 ─────────────────────────────

    @staticmethod
    def _score_similarity(analysis: Dict) -> float:
        s = analysis.get("similarity", {}).get("score", 0)
        if s > 80:
            return 100.0
        if s > 60:
            return 80.0
        if s > 40:
            return 50.0
        if s > 20:
            return 30.0
        return 0.0

    @staticmethod
    def _score_patterns(analysis: Dict) -> float:
        factors = [f.lower() for f in analysis.get("risk_factors", [])]
        words = sum(1 for f in factors if "keyword" in f)
        shape = sum(1 for f in factors if any(x in f for x in ("hyphen", "digit", "long")))
        return min(100.0, words * 20 + shape * 12)

    @staticmethod
    def _score_dns(analysis: Dict) -> float:
        return 100.0 if analysis.get("technical", {}).get("dns_resolved") is False else 0.0

    def _score_tld(self, domain: str) -> float:
        return 100.0 if domain.lower().endswith(tuple(self.tlds)) else 0.0

    @staticmethod
    def _score_entropy(analysis: Dict) -> float:
        ent = analysis.get("entropy", 0.0)
        if ent > 4.5:
            return 100.0
        if ent > 4.0:
            return 60.0
        if ent > 3.5:
            return 40.0
        return 0.0

    @staticmethod
    def _score_homograph(analysis: Dict) -> float:
        return 100.0 if analysis.get("homograph", {}).get("detected") else 0.0

    # ── Classification helpers ────────────────────────────────────────────

    def classify(self, score: int) -> str:
        return next((level for least, level in self.levels if score >= least), "MINIMAL")

    def color(self, score: int) -> str:
        return {
            "CRITICAL": "#c93a25",
            "HIGH": "#7d4a26",
            "MEDIUM": "#b88a4d",
            "LOW": "#5b646b",
            "MINIMAL": "#5b646b",
        }[self.classify(score)]

    def report(self, domain: str, analysis: Dict, score: int, ics_det=None) -> Dict:
        """Generate a structured threat report."""
        level = self.classify(score)
        rpt = {
            "domain": domain,
            "readable": analysis.get("readable", domain),
            "lookalikes": analysis.get("homograph", {}).get("chars", {}),
            "risk_score": score,
            "threat_level": level,
            "color": self.color(score),
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "recommendations": self._recommendations(level, analysis),
            "summary": self._summary(domain, score, analysis),
        }
        if ics_det and getattr(ics_det, "is_ics_targeted", False):
            rpt["ics_context"] = {
                "category": ics_det.category.value if ics_det.category else None,
                "vendors": ics_det.matched_vendors,
                "protocols": ics_det.matched_protocols,
                "sector": ics_det.sector,
                "mitre_techniques": ics_det.mitre_techniques,
                "confidence": ics_det.confidence,
            }
        return rpt

    @staticmethod
    def _recommendations(level: str, analysis: Dict) -> List[str]:
        recs = []
        if level == "CRITICAL":
            recs.extend([
                "Check the name first: who registered it, when, and what an isolated browser shows",
                "If it is phishing, block it in DNS, the proxy and the firewall, plant network too",
                "Tell the security team, and the control engineers if the name is aimed at them",
                "Look for other names with the same wording",
            ])
        elif level == "HIGH":
            recs.extend([
                "Check the name first, then block it in DNS and the web proxy if it is phishing",
                "Tell the owners of the system or the brand it imitates",
                "Keep it under watch, because a page may appear on it later",
            ])
        elif level == "MEDIUM":
            recs.extend([
                "Keep it under watch, because a page may appear on it later",
                "Check whether anyone on your network has opened it",
            ])
        else:
            recs.append("Nothing to do now")

        if analysis.get("similarity", {}).get("typosquat"):
            recs.append("If the brand is yours, ask the registrar or the host to take it down")
        if analysis.get("homograph", {}).get("detected"):
            recs.append("It has look-alike letters, so read it letter by letter")

        return recs

    def _summary(self, domain: str, score: int, analysis: Dict) -> str:
        target = analysis.get("similarity", {}).get("target") or "no brand"
        return f"{domain}: {self.classify(score).lower()} risk, {score} of 100, imitates {target}"
