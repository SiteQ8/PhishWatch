#!/usr/bin/env python3
"""
PhishWatch: the Flask and SocketIO application.

Author: Ali AlEnezi (SiteQ8)
"""

import csv
import io
import itertools
import json
import logging
import os
import queue
import threading
from datetime import datetime, timezone
from typing import Dict, List, Optional

from flask import Flask, Response, jsonify, render_template, request
from flask_socketio import SocketIO, emit

from phishwatch import __version__
from phishwatch.config import Config
from phishwatch.core.certstream_monitor import CertStreamMonitor
from phishwatch.core.domain_analyzer import DomainAnalyzer
from phishwatch.core.ics_iot_detector import ICSIoTDetector
from phishwatch.core.names import registered
from phishwatch.core.opensquat_integration import OpenSquatIntegration
from phishwatch.core.threat_classifier import ThreatClassifier

logging.basicConfig(format=Config.LOG_FORMAT)
logging.getLogger().setLevel(Config.LOG_LEVEL.upper())
logger = logging.getLogger(__name__)


class PhishWatch:
    """Core application orchestrator."""

    def __init__(self, config: Optional[Config] = None):
        self.cfg = config or Config()

        # Flask
        self.app = Flask(
            __name__,
            template_folder="templates",
            static_folder="static",
        )
        self.app.config.from_object(self.cfg)
        self.socketio = SocketIO(self.app, cors_allowed_origins="*", async_mode="threading")

        # Your own brands, and every word a name must contain to be looked at
        self.brands: List[str] = list(self.cfg.BRANDS)
        built_in = self.cfg.DEFAULT_WATCHLIST if self.cfg.BUILT_IN_WORDS else []
        self.words: List[str] = list(dict.fromkeys(built_in + self.brands))

        # Engines
        self.analyzer = DomainAnalyzer(self.brands)
        self.classifier = ThreatClassifier(self.cfg)
        self.ics_detector = ICSIoTDetector(self.cfg)
        self.certstream = CertStreamMonitor(
            url=self.cfg.CERTSTREAM_URL,
            keywords=self.words,
            own=self.brands,
        )
        self.opensquat = OpenSquatIntegration(keywords=self.words)

        # State
        self.detections: List[Dict] = []
        self._ids = itertools.count(1)
        self.monitoring = False
        self._over = threading.Event()               # set when this round of monitoring ends
        self._to_look_up: queue.Queue = queue.Queue(maxsize=1000)
        self._lock = threading.Lock()

        # Counters
        self.stats = {
            "total": 0,
            "critical": 0,
            "high": 0,
            "ics_targeted": 0,
            "avg_risk": 0.0,
            "monitoring": False,
        }

        self._register_routes()
        self._register_socket_events()

    # ── Routes ────────────────────────────────────────────────────────────

    def _register_routes(self):
        @self.app.route("/")
        def index():
            return render_template("dashboard.html", version=__version__, stats=self.stats)

        @self.app.route("/api/v2/status")
        def api_status():
            return jsonify({
                "app": self.cfg.APP_NAME,
                "version": __version__,
                "monitoring": self.monitoring,
                "certificates": self.certstream.status(),
                "stats": self._calc_stats(),
            })

        @self.app.route("/api/v2/detections")
        def api_detections():
            risk = request.args.get("risk", "all")
            source = request.args.get("source", "all")
            ics_only = request.args.get("ics_only", "false") == "true"
            limit = min(int(request.args.get("limit", 100)), 1000)

            filtered = self._filter(risk, source, ics_only)
            return jsonify({"detections": filtered[:limit], "total": len(filtered)})

        @self.app.route("/api/v2/start", methods=["POST"])
        def api_start():
            if not self.monitoring:
                self._start_monitoring()
            return jsonify({"status": "monitoring", "active": True})

        @self.app.route("/api/v2/stop", methods=["POST"])
        def api_stop():
            if self.monitoring:
                self._stop_monitoring()
            return jsonify({"status": "stopped", "active": False})

        @self.app.route("/api/v2/analyze", methods=["POST"])
        def api_analyze():
            data = request.get_json(silent=True) or {}
            domain = data.get("domain", "").strip()
            if not domain:
                return jsonify({"error": "domain required"}), 400
            score, analysis, ics_det = self._score(domain)
            report = self.classifier.report(domain, analysis, score, ics_det)
            return jsonify(report)

        @self.app.route("/api/v2/keywords", methods=["GET", "POST", "DELETE"])
        def api_keywords():
            if request.method == "GET":
                return jsonify({"keywords": self.words})
            data = request.get_json(silent=True) or {}
            kw = data.get("keyword", "").strip().lower()
            if request.method == "POST" and kw:
                self._watch(self.words + [kw], self.brands + [kw])
                return jsonify({"keywords": self.words})
            if request.method == "DELETE" and kw:
                self._watch([w for w in self.words if w != kw], [b for b in self.brands if b != kw])
                return jsonify({"keywords": self.words})
            return jsonify({"error": "keyword required"}), 400

        @self.app.route("/api/v2/export")
        def api_export():
            fmt = request.args.get("format", "csv")
            if fmt == "json":
                return Response(
                    json.dumps(self.detections, indent=2),
                    mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=phishwatch_export.json"},
                )
            # CSV
            buf = io.StringIO()
            fields = [
                "id", "domain", "risk_score", "threat_level", "source", "log",
                "timestamp", "similarity_target", "ics_targeted", "ics_category",
                "ics_sector", "ip_address",
            ]
            w = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
            w.writeheader()
            for d in self.detections:
                row = {
                    "id": d.get("id"),
                    "domain": d.get("domain"),
                    "risk_score": d.get("risk_score"),
                    "threat_level": d.get("threat_level"),
                    "source": d.get("source"),
                    "log": d.get("log", ""),
                    "timestamp": d.get("timestamp"),
                    "similarity_target": d.get("similarity", {}).get("target", ""),
                    "ics_targeted": d.get("ics_targeted", False),
                    "ics_category": d.get("ics_category", ""),
                    "ics_sector": d.get("ics_sector", ""),
                    "ip_address": d.get("ip_address", ""),
                }
                w.writerow(row)
            return Response(
                buf.getvalue(),
                mimetype="text/csv",
                headers={"Content-Disposition": "attachment; filename=phishwatch_export.csv"},
            )

    # ── Socket events ─────────────────────────────────────────────────────

    def _register_socket_events(self):
        @self.socketio.on("connect")
        def on_connect():
            emit("stats_update", self._calc_stats())

        @self.socketio.on("request_detections")
        def on_request(data):
            filters = data.get("filters", {})
            result = self._filter(
                filters.get("risk", "all"),
                filters.get("source", "all"),
                filters.get("ics_only", False),
            )
            emit("detections_update", {"detections": result[:100]})

    # ── Monitoring ────────────────────────────────────────────────────────

    def _start_monitoring(self):
        self.monitoring = True
        self.stats["monitoring"] = True
        self._over = over = threading.Event()

        for work in [self._look_up_loop] * 4 + [self._opensquat_loop]:
            threading.Thread(target=work, args=(over,), daemon=True).start()
        self.certstream.start(self._on_certificate_name)

        self.socketio.emit("stats_update", self._calc_stats())
        logger.info("Monitoring started")

    def _stop_monitoring(self):
        self.monitoring = False
        self.stats["monitoring"] = False
        self._over.set()
        self.certstream.stop()
        self.socketio.emit("stats_update", self._calc_stats())
        logger.info("Monitoring stopped")

    def _opensquat_loop(self, over: threading.Event):
        while not over.is_set():
            try:
                for r in self.opensquat.scan():
                    if not over.is_set():
                        self._on_domain_found(r["domain"], {"source": "openSquat"})
            except Exception as exc:
                logger.error("openSquat loop error: %s", exc)
            over.wait(self.cfg.OPENSQUAT_SCAN_INTERVAL)

    def _on_certificate_name(self, domain: str, metadata: Dict) -> None:
        """
        Called while the certificates are read, dozens of times a second, so nothing here may wait.
        Most names score too low whatever DNS says. The others are looked up beside the reading.
        """
        if self._score(domain, look_up=False)[0] >= self.cfg.MEDIUM_THRESHOLD:
            self._to_look_up.put((domain, metadata))

    def _look_up_loop(self, over: threading.Event):
        while not over.is_set():
            try:
                self._on_domain_found(*self._to_look_up.get(timeout=1))
            except queue.Empty:
                pass

    def _score(self, domain: str, look_up: bool = True):
        analysis = self.analyzer.analyze(domain, look_up)
        ics_det = self.ics_detector.analyze(domain)
        return self.classifier.calculate_risk(domain, analysis, ics_det), analysis, ics_det

    def _on_domain_found(self, domain: str, metadata: Dict) -> None:
        """Scores a name, and lists it when the score is high enough."""
        try:
            score, analysis, ics_det = self._score(domain)
            if score < self.cfg.MEDIUM_THRESHOLD:
                return  # Skip low-risk

            under = registered(domain)
            level = self.classifier.classify(score)
            detection = {
                "id": next(self._ids),
                "domain": domain,
                "registered": under,
                "readable": analysis["readable"],
                "risk_score": score,
                "threat_level": level,
                "color": self.classifier.color(score),
                "source": metadata.get("source", "Certificates"),
                "log": metadata.get("log", ""),
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "similarity": analysis.get("similarity", {}),
                "risk_factors": analysis.get("risk_factors", []),
                "entropy": analysis.get("entropy", 0.0),
                "homograph": analysis.get("homograph", {}),
                "ip_address": analysis.get("technical", {}).get("ip_address", ""),
                # ICS/OT context
                "ics_targeted": ics_det.is_ics_targeted,
                "ics_category": ics_det.category.value if ics_det.category else None,
                "ics_sector": ics_det.sector if ics_det.is_ics_targeted else None,
                "ics_vendors": ics_det.matched_vendors,
                "ics_protocols": ics_det.matched_protocols,
                "ics_terms": ics_det.matched_terms,
                "ics_mitre": ics_det.mitre_techniques,
                "ics_confidence": ics_det.confidence,
            }

            with self._lock:
                # one domain is listed once. Its other names get certificates too, in several logs
                if any(d["registered"] == under for d in self.detections):
                    return
                self.detections.insert(0, detection)
                if len(self.detections) > self.cfg.MAX_DETECTIONS:
                    self.detections = self.detections[: self.cfg.MAX_DETECTIONS]

            # Broadcast
            self.socketio.emit("new_detection", detection)
            self.socketio.emit("stats_update", self._calc_stats())

            logger.info("Detection: %s [%s] score=%d ics=%s",
                        domain, level, score, ics_det.is_ics_targeted)

        except Exception as exc:
            logger.error("Processing error for %s: %s", domain, exc)

    # ── Helpers ───────────────────────────────────────────────────────────

    def _watch(self, words: List[str], brands: List[str]) -> None:
        """Give the new words to both sources, and the brands among them to the scoring."""
        self.words, self.brands = list(dict.fromkeys(words)), list(dict.fromkeys(brands))
        self.certstream.update_keywords(self.words, self.brands)
        self.opensquat.keywords = self.words
        self.analyzer.own_brands = self.brands

    def _filter(self, risk: str, source: str, ics_only: bool = False) -> List[Dict]:
        result = self.detections
        if risk != "all":
            levels = ("LOW", "MINIMAL") if risk == "low" else (risk.upper(),)
            result = [d for d in result if d["threat_level"] in levels]
        if source != "all":
            wanted = source.lower().replace("certstream", "certificates")  # its name before 2.2
            result = [d for d in result if d["source"].lower() == wanted]
        if ics_only:
            result = [d for d in result if d.get("ics_targeted")]
        return result

    def _calc_stats(self) -> Dict:
        n = len(self.detections)
        crit = sum(1 for d in self.detections if d["threat_level"] == "CRITICAL")
        high = sum(1 for d in self.detections if d["threat_level"] == "HIGH")
        ics = sum(1 for d in self.detections if d.get("ics_targeted"))
        avg = sum(d["risk_score"] for d in self.detections) / n if n else 0.0
        return {
            "total": n,
            "critical": crit,
            "high": high,
            "ics_targeted": ics,
            "avg_risk": round(avg, 1),
            "monitoring": self.monitoring,
        }

    def run(self, host: str = "0.0.0.0", port: int = 5000, debug: bool = False):
        logger.info("PhishWatch v%s starting on %s:%d", __version__, host, port)
        self.socketio.run(self.app, host=host, port=port, debug=debug, allow_unsafe_werkzeug=True)


# ── Module-level instances for Gunicorn ───────────────────────────────────

_pw = PhishWatch()
app = _pw.app
socketio = _pw.socketio


if __name__ == "__main__":
    # The Werkzeug debugger allows remote code execution; enable it only when explicitly requested.
    _pw.run(debug=os.environ.get("PHISHWATCH_DEBUG", "").lower() in ("1", "true", "yes"))
