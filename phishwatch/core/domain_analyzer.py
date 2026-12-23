"""
Domain Analyzer v2
Domain analysis for phishing detection with
entropy calculation, homograph detection, and ICS awareness.
"""

import logging
import math
import re
import socket
from collections import Counter
from datetime import datetime, timezone
from typing import Dict, Iterable, List

from phishwatch.config import Config
from phishwatch.core.names import carries, is_own_site

logger = logging.getLogger(__name__)


class DomainAnalyzer:
    """Domain analysis engine."""

    KNOWN_BRANDS = [
        "paypal", "microsoft", "google", "amazon", "apple", "facebook",
        "netflix", "dropbox", "adobe", "zoom", "linkedin", "twitter",
        "instagram", "whatsapp", "spotify", "github", "stackoverflow",
        "slack", "salesforce", "okta", "atlassian", "cloudflare",
        "office365", "outlook", "onedrive", "sharepoint", "gmail", "icloud",
        "telegram", "discord", "tiktok", "snapchat", "reddit", "twitch", "youtube",
        "walmart", "shopify", "alibaba", "fedex", "usps", "dhl",
        "wellsfargo", "bankofamerica", "citibank", "mastercard",
        "venmo", "coinbase", "binance", "metamask",
        # ICS Vendors
        "siemens", "schneider", "rockwell", "honeywell", "abb",
        "emerson", "yokogawa", "mitsubishi", "omron", "beckhoff",
        "aveva", "wonderware", "factorytalk", "ge-digital",
        "moxa", "advantech", "triconex", "foxboro", "wincc", "codesys",
    ]
    # Watched names that are everyday words as well, such as target, square and visa, are left
    # out of the list: as brands they would put too many harmless names in front of the analyst.

    SUSPICIOUS_KEYWORDS = [
        "login", "signin", "sign-in", "verify", "account", "update",
        "suspend", "confirm", "support", "billing", "payment",
        "secure", "auth", "credential", "password", "reset",
        "urgent", "alert", "notification", "activate",
        # ICS-specific
        "firmware", "patch", "license", "activation", "portal",
        "remote-access", "vpn", "gateway",
    ]

    HOMOGRAPH_MAP = {
        "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
        "\u0443": "y", "\u0445": "x", "\u0441": "c", "\u0456": "i",
        "\u03bf": "o", "\u03c1": "p", "\u03b1": "a",
        "\u0261": "g", "\u0131": "i",
    }

    def __init__(self, own_brands: Iterable[str] = ()):
        """own_brands: names you protect, scored like the brands above."""
        self.own_brands = [b.lower() for b in own_brands]

    @staticmethod
    def readable(domain: str) -> str:
        """The name as a visitor sees it. The logs hold it in its xn-- form."""
        labels = []
        for label in domain.split("."):
            if label.lower().startswith("xn--"):
                try:
                    label = label[4:].encode("ascii").decode("punycode")
                except UnicodeError:
                    pass
            labels.append(label)
        return ".".join(labels)

    @classmethod
    def plain(cls, domain: str) -> str:
        """The name with its look-alike letters turned into the plain ones they pass for."""
        return "".join(cls.HOMOGRAPH_MAP.get(ch, ch) for ch in cls.readable(domain).lower())

    def analyze(self, domain: str, look_up: bool = True) -> Dict:
        """
        Full analysis pipeline for a domain.

        look_up: ask DNS for its address. Without it the name is taken as one that does not resolve,
        which gives it the highest score that DNS could.
        """
        result: Dict = {
            "domain": domain,
            "readable": self.readable(domain),
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "risk_factors": [],
            "similarity": {},
            "entropy": 0.0,
            "technical": {},
        }

        try:
            plain = self.plain(domain)
            result["similarity"] = self._similarity_analysis(plain)
            result["entropy"] = self._shannon_entropy(plain.split(".")[0])
            result["risk_factors"] = self._pattern_analysis(plain)
            result["technical"] = {"dns_resolved": False}
            if look_up:
                result["technical"] = self._technical_analysis(domain)
            result["homograph"] = self._homograph_check(self.readable(domain))
        except Exception as exc:
            logger.error("Analysis error for %s: %s", domain, exc)
            result["error"] = str(exc)

        return result

    # ── Similarity ────────────────────────────────────────────────────────

    def _similarity_analysis(self, domain: str) -> Dict:
        dl = domain.lower()
        best = {"target": "", "score": 0, "distance": 999, "typosquat": False}

        if is_own_site(dl):
            return best
        for brand in self.KNOWN_BRANDS + self.own_brands:
            if not carries(dl, brand, own=brand in self.own_brands):
                continue
            if f".{dl}".endswith(f".{brand}.com"):
                continue  # the brand's own site
            dist = self._levenshtein(brand, dl.split(".")[0])
            typo = self._is_typosquat(brand, dl)
            score = max(0, 100 - dist * 8)
            if typo:
                score = max(score, 92)
            if score > best["score"]:
                best = {"target": brand, "score": score, "distance": dist, "typosquat": typo}

        return best

    def _is_typosquat(self, brand: str, domain: str) -> bool:
        subs = {"o": "0", "i": "1", "l": "1", "e": "3", "a": "@", "g": "9", "s": "5"}
        for orig, rep in subs.items():
            if brand.replace(orig, rep) in domain:
                return True
        for i in range(len(brand)):
            omit = brand[:i] + brand[i + 1 :]
            if len(omit) > 2 and omit in domain:
                return True
        for add in ["-", "1", "s", "x", "z", "online", "login"]:
            if (brand + add) in domain or (add + brand) in domain:
                return True
        return False

    @staticmethod
    def _levenshtein(s1: str, s2: str) -> int:
        if len(s1) < len(s2):
            return DomainAnalyzer._levenshtein(s2, s1)
        if not s2:
            return len(s1)
        prev = list(range(len(s2) + 1))
        for i, c1 in enumerate(s1):
            curr = [i + 1]
            for j, c2 in enumerate(s2):
                curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (c1 != c2)))
            prev = curr
        return prev[-1]

    # ── Entropy ───────────────────────────────────────────────────────────

    @staticmethod
    def _shannon_entropy(text: str) -> float:
        if not text:
            return 0.0
        freq = Counter(text)
        length = len(text)
        return -sum((c / length) * math.log2(c / length) for c in freq.values())

    # ── Pattern analysis ──────────────────────────────────────────────────

    def _pattern_analysis(self, domain: str) -> List[str]:
        factors = []
        dl = domain.lower()

        for kw in self.SUSPICIOUS_KEYWORDS:
            if kw in dl:
                factors.append(f"Suspicious keyword: {kw}")

        if dl.count("-") > 3:
            factors.append("Excessive hyphens")
        if len(re.findall(r"\d", dl)) > 4:
            factors.append("Excessive digits")

        for tld in Config.SUSPICIOUS_TLDS:
            if dl.endswith(tld):
                factors.append(f"Suspicious TLD: {tld}")

        if len(domain) > 60:
            factors.append("Unusually long domain")

        entropy = self._shannon_entropy(dl.split(".")[0])
        if entropy > 4.2:
            factors.append(f"High entropy ({entropy:.2f}), possibly made by a program (DGA)")

        return factors

    # ── Technical ─────────────────────────────────────────────────────────

    def _technical_analysis(self, domain: str) -> Dict:
        tech: Dict = {}
        try:
            ip = socket.gethostbyname(domain)
            tech["ip_address"] = ip
        except socket.gaierror:
            tech["dns_resolved"] = False
        except Exception as exc:
            tech["error"] = str(exc)
        return tech

    # ── Homograph ─────────────────────────────────────────────────────────

    def _homograph_check(self, domain: str) -> Dict:
        found = {}
        for ch in domain:
            if ch in self.HOMOGRAPH_MAP:
                found[ch] = self.HOMOGRAPH_MAP[ch]
        return {"detected": bool(found), "chars": found}
