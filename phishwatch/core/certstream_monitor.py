"""
The names on new certificates.

They come straight from the public logs, or from a CertStream server when CERTSTREAM_URL names one.
"""

import logging
import threading
import time
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional

from phishwatch.core.certificate_logs import CertificateLogs
from phishwatch.core.domain_analyzer import DomainAnalyzer
from phishwatch.core.names import carries, is_own_site

logger = logging.getLogger(__name__)

SILENCE = 60  # seconds without a certificate before the source is called silent


class CertStreamMonitor:
    """Hands over the names that carry a watched word."""

    def __init__(self, url: str = "", keywords: Optional[List[str]] = None,
                 own: Optional[List[str]] = None):
        """
        url: a CertStream server to listen to. Without it the public logs are read here.
        own: those of the keywords that are your own brands.
        """
        self.url = url
        self.update_keywords(keywords or [], own or [])
        self.read = 0          # certificates since the start
        self.latest = 0.0      # when the latest was written to its log
        self._heard = 0.0      # when anything was heard last
        self._running = False
        self._logs: Optional[CertificateLogs] = None
        self._callback: Optional[Callable] = None

    @property
    def is_running(self) -> bool:
        return self._running

    def start(self, callback: Callable[[str, Dict], None]) -> None:
        """Start reading. callback(domain, metadata) is called for the names worth a look."""
        if self._running:
            return
        self._callback = callback
        self._running = True
        self.read, self.latest, self._heard = 0, 0.0, time.time()
        target = self._listen if self.url else self._read_logs
        threading.Thread(target=target, daemon=True, name="certificates").start()
        logger.info("Reading certificates from %s", self.url or "the public logs")

    def stop(self) -> None:
        self._running = False
        if self._logs:
            self._logs.stop()
        logger.info("Stopped reading certificates")

    def update_keywords(self, keywords: List[str], own: Optional[List[str]] = None) -> None:
        self.keywords = [k.lower() for k in keywords]
        self.own = {o.lower() for o in (own or [])}

    def status(self) -> Dict:
        """How many certificates were read, the time of the latest, and whether they still come."""
        return {
            "read": self.read,
            "latest": self._iso(self.latest) if self.latest else None,
            "silent": self._running and time.time() - self._heard > SILENCE,
        }

    # ── The two ways ──────────────────────────────────────────────────────

    def _read_logs(self) -> None:
        self._logs = CertificateLogs(self._certificate)
        self._logs.run()

    def _listen(self) -> None:
        try:
            import certstream  # type: ignore

            def handler(message, context):
                if not self._running:
                    raise StopIteration()
                if message.get("message_type") == "certificate_update":
                    self._process(message)

            certstream.listen_for_events(handler, url=self.url)
        except StopIteration:
            pass
        except Exception as exc:
            logger.error("CertStream error: %s", exc)
        finally:
            self._running = False

    def _process(self, message: Dict) -> None:
        """A certificate in the form of CertStream."""
        try:
            data = message["data"]
            names = data["leaf_cert"].get("all_domains", [])
            self._certificate(names, data["source"]["name"], data["seen"])
        except (KeyError, TypeError) as exc:
            logger.debug("Skipping malformed cert message: %s", exc)

    # ── What both do with a certificate ───────────────────────────────────

    def _certificate(self, names: List[str], log: str, seen: float) -> None:
        self.read += 1
        self.latest = max(self.latest, seen)
        self._heard = time.time()
        if not self._callback:
            return
        about = {"source": "Certificates", "log": log, "seen": self._iso(seen)}
        for name in names:
            name = name[2:] if name.startswith("*.") else name
            if self._is_interesting(name):
                self._callback(name, about)

    def _is_interesting(self, domain: str) -> bool:
        dl = DomainAnalyzer.plain(domain)
        if is_own_site(dl):
            return False
        return any(kw != dl and carries(dl, kw, kw in self.own) for kw in self.keywords)

    @staticmethod
    def _iso(seconds: float) -> str:
        return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
