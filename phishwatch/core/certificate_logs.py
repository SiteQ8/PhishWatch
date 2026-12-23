"""
The public certificate logs, read directly.

Whoever issues a certificate writes it into public logs. Several of these logs also publish the
names alone, 256 certificates to a file of about 6 KB, for programs that need nothing else:
https://github.com/FiloSottile/sunlight/blob/main/names-tiles.md
"""

import json
import logging
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List

import requests

from phishwatch import __url__, __version__

logger = logging.getLogger(__name__)

LOG_LIST = "https://www.gstatic.com/ct/log_list/v3/log_list.json"

# The logs that are read. Together they hold about 96 of every 100 new certificates.
# When one of them is gone, the next in the list that publishes names takes its place.
FIRST = ["Sycamore", "Willow", "Tuscolo", "Gouda", "Eszigno"]

FILE = 256  # certificates in one file
LONGEST = timedelta(days=200)  # a certificate issued today ends within this time

# The people who run the logs ask readers to say who they are
WHO = {"User-Agent": f"PhishWatch/{__version__} (+{__url__})"}


def fetch(url: str) -> str:
    """The text at an address, or an exception."""
    answer = requests.get(url, headers=WHO, timeout=20)
    answer.raise_for_status()
    answer.encoding = "utf-8"
    return answer.text


def file_at(number: int, count: int = FILE) -> str:
    """File 1234567 stands at x001/x234/567. One that is not full yet ends with its count."""
    digits = str(number)
    digits = digits.zfill((len(digits) + 2) // 3 * 3)
    groups = [digits[i:i + 3] for i in range(0, len(digits), 3)]
    path = "/".join([f"x{g}" for g in groups[:-1]] + groups[-1:])
    return path if count == FILE else f"{path}.p/{count}"


def families(log_list: Dict, now: datetime) -> Dict[str, List[Dict]]:
    """
    The logs that take new certificates, each with its parts.

    A log is kept in parts, one for the certificates that end in each half of a year, so what is
    issued today can go to several of them.
    """
    logs: Dict[str, List[Dict]] = {name: [] for name in FIRST}
    for operator in log_list["operators"]:
        for part in operator.get("tiled_logs", []):
            if not {"usable", "qualified"} & set(part.get("state", {})):
                continue
            ends = part["temporal_interval"]
            first, last = (datetime.fromisoformat(ends[k].replace("Z", "+00:00"))
                           for k in ("start_inclusive", "end_exclusive"))
            if last <= now or first >= now + LONGEST:
                continue
            name = part["description"].split(" ")[-1].split("20")[0]  # Tuscolo2027h1
            logs.setdefault(name, []).append(
                {"name": part["description"], "url": part["monitoring_url"].rstrip("/") + "/"})
    return logs


class CertificateLogs:
    """Follows the logs and hands over the names on each new certificate."""

    def __init__(self, found: Callable[[List[str], str, float], None],
                 get: Callable[[str], str] = fetch):
        """found: called with the names, the log and the time, in seconds, of a certificate."""
        self.found = found
        self.get = get
        self.logs: List[Dict] = []
        self._over = threading.Event()
        self._known = (set(), set())
        self._lock = threading.Lock()

    def run(self) -> None:
        """Reads until stop() is called. Every part of a log has a thread of its own."""
        wait = 5
        while not self.logs and not self._over.is_set():
            try:
                self.logs = self.open()
            except Exception as exc:
                logger.error("No log answers, trying again in %d seconds: %s", wait, exc)
                self._over.wait(wait)
                wait = min(wait * 2, 300)
        readers = [threading.Thread(target=self.follow, args=(log,), daemon=True, name=log["name"])
                   for log in self.logs]
        for reader in readers:
            reader.start()
        for reader in readers:
            reader.join()

    def stop(self) -> None:
        self._over.set()

    def open(self) -> List[Dict]:
        """The parts of the logs that answer, until there are as many logs as were wanted."""
        logs = families(json.loads(self.get(LOG_LIST)), datetime.now(timezone.utc))
        opened: List[Dict] = []
        count = 0
        for parts in logs.values():
            answered = [part for part in parts if self._answers(part)]
            opened += answered
            count += bool(answered)
            if count == len(FIRST):
                break
        if not opened:
            raise RuntimeError("none of them gives names")
        logger.info("Reading %s", ", ".join(log["name"] for log in opened))
        return opened

    def _answers(self, log: Dict) -> bool:
        """
        Whether a part tells its size and gives a file of names.

        Reading begins with its last full file.
        """
        try:
            size = self.size(log)
            log["next"] = max(0, size - size % FILE - FILE)
            log["read"] = time.time()
            if size >= FILE:
                self.get(f"{log['url']}tile/names/{file_at(log['next'] // FILE)}")
            return True
        except Exception as exc:
            logger.info("%s is left out: %s", log["name"], exc)
            return False

    def size(self, log: Dict) -> int:
        """How many certificates the log holds now: the second line of its signed note."""
        return int(self.get(f"{log['url']}checkpoint").split("\n")[1])

    def follow(self, log: Dict) -> None:
        failed = 0
        while not self._over.is_set():
            files = 0
            try:
                files = self.catch_up(log)
                failed = 0
            except Exception as exc:
                failed += 1
                logger.warning("%s: %s", log["name"], exc)
            # a busy log is asked every ten seconds, and one with nothing new every thirty
            self._over.wait(min(10 * 2 ** failed, 300) if failed else 10 if files else 30)

    def catch_up(self, log: Dict) -> int:
        """Reads what the log has gained. Gives the number of full files."""
        size = self.size(log)
        full = size - size % FILE
        if full - log["next"] > 1000 * FILE:
            logger.warning("%s ran ahead, and %d certificates in it were not read",
                           log["name"], full - FILE - log["next"])
            log["next"] = full - FILE
        files = 0
        while log["next"] < full and not self._over.is_set():
            self.read(log, FILE)
            files += 1
        # a quiet log needs hours to fill a file, so what it holds is read once a minute
        if log["next"] < size and time.time() - log["read"] > 60:
            self.read(log, size % FILE)
        return files

    def read(self, log: Dict, count: int) -> None:
        number = log["next"] // FILE
        lines = self.get(f"{log['url']}tile/names/{file_at(number, count)}").strip().split("\n")
        if len(lines) != count:
            raise RuntimeError(f"gave {len(lines)} of {count} certificates")
        for line in lines[log["next"] - number * FILE:]:
            entry = json.loads(line)
            names = entry.get("DNS") or []
            if names and self._is_new(names):
                self.found(names, log["name"], entry["Timestamp"] / 1000)
        log["next"] = number * FILE + count
        log["read"] = time.time()

    def _is_new(self, names: List[str]) -> bool:
        """
        The same certificate is in several logs, and often twice in each: before it is issued
        and after.
        """
        key = " ".join(names)
        with self._lock:
            now, before = self._known
            if key in now or key in before:
                return False
            now.add(key)
            if len(now) > 200_000:
                self._known = (set(), now)
        return True

