import csv
import io
import json
import os
import threading
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.csv"
# Since 2025 URLhaus exports need the Auth-Key inside the URL path
URLHAUS_URL = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"
OPENPHISH_URL = "https://openphish.com/feed.txt"  # free community phishing feed, no key


def _abusech_headers() -> dict:
    """abuse.ch asks for a free Auth-Key (https://auth.abuse.ch). Put it in .env:
    ABUSECH_AUTH_KEY=...  Without it some feeds may refuse the download."""
    key = os.getenv("ABUSECH_AUTH_KEY", "").strip()
    return {"Auth-Key": key} if key else {}

# Platforms where one host serves files of many unrelated users (Discord attachments,
# GitHub, Google Drive...). A single bad file there must not make the whole site "malicious":
# for these we only flag the exact URL that is in the feed, never the host.
SHARED_PLATFORMS = {
    "discord.com", "discordapp.com", "discordapp.net", "discord.gg",
    "github.com", "githubusercontent.com", "gitlab.com", "bitbucket.org",
    "google.com", "googleusercontent.com", "googleapis.com", "goo.gl", "youtube.com", "youtu.be",
    "dropbox.com", "dropboxusercontent.com", "live.com", "1drv.ms", "sharepoint.com",
    "office.com", "microsoft.com", "windows.net", "azureedge.net", "onedrive.com",
    "amazonaws.com", "cloudfront.net", "mediafire.com", "mega.nz", "t.me", "telegram.org",
    "telegra.ph", "pastebin.com", "archive.org", "linkedin.com", "facebook.com", "instagram.com",
    "twitter.com", "x.com", "yandex.ru", "yandex.kz", "disk.yandex.ru", "mail.ru", "cloud.mail.ru",
    "apple.com", "icloud.com", "wetransfer.com", "box.com", "bit.ly", "tinyurl.com", "cutt.ly",
    "notion.so", "canva.com", "figma.com", "slack.com", "zoom.us", "cdn.jsdelivr.net", "jsdelivr.net",
    "tryhackme.com", "hackthebox.com",
}


def _url_key(url: str) -> str | None:
    """host + path without query/fragment, lowercased host; used for exact-URL matching."""
    try:
        parsed = urlparse(url if "://" in url else "http://" + url)
    except ValueError:
        return None
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        return None
    return host + (parsed.path.rstrip("/") or "")


def _reg(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in {"co", "com", "org", "net", "gov", "edu", "ac"} and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_shared_platform(host: str | None) -> bool:
    if not host:
        return False
    host = host.lower().rstrip(".")
    return host in SHARED_PLATFORMS or _reg(host) in SHARED_PLATFORMS


CACHE_PATH = os.getenv("PHANTOM_INTEL_CACHE", "data/threat_intel.json")
REFRESH_INTERVAL_HOURS = 6
HTTP_TIMEOUT = 20


def _download(url: str, max_seconds: int = 90, max_bytes: int = 60 * 1024 * 1024) -> bytes:
    """GET with a hard limit on total time and size (requests' timeout is per read only)."""
    import time
    started = time.monotonic()
    chunks, size = [], 0
    with requests.get(url, timeout=HTTP_TIMEOUT, stream=True) as resp:
        resp.raise_for_status()
        for chunk in resp.iter_content(chunk_size=256 * 1024):
            chunks.append(chunk)
            size += len(chunk)
            if size > max_bytes:
                raise RuntimeError(f"файл больше {max_bytes // (1024 * 1024)} МБ, загрузка остановлена")
            if time.monotonic() - started > max_seconds:
                raise RuntimeError(f"загрузка дольше {max_seconds} с, остановлена (медленный интернет?)")
    return b"".join(chunks)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _strip_comments(text: str):
    for line in text.splitlines():
        if line and not line.startswith("#"):
            yield line


class ThreatIntel:
    def __init__(self, cache_path: str = CACHE_PATH):
        self.cache_path = cache_path
        self._lock = threading.Lock()
        self.c2_ips: dict[str, dict] = {}
        self.malicious_hosts: dict[str, dict] = {}
        self.feeds: dict[str, dict] = {}
        self._load_cache()

    @property
    def ready(self) -> bool:
        return bool(self.c2_ips or self.malicious_hosts)

    def _load_cache(self) -> None:
        if not os.path.exists(self.cache_path):
            return
        try:
            with open(self.cache_path, "r", encoding="utf-8") as fh:
                blob = json.load(fh)
            self.c2_ips = blob.get("c2_ips", {})
            self.malicious_hosts = blob.get("malicious_hosts", {})
            self.feeds = blob.get("feeds", {})
        except (OSError, ValueError):
            pass

    def _save_cache(self) -> None:
        os.makedirs(os.path.dirname(self.cache_path) or ".", exist_ok=True)
        blob = {
            "c2_ips": self.c2_ips,
            "malicious_hosts": self.malicious_hosts,
            "feeds": self.feeds,
        }
        tmp = f"{self.cache_path}.tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(blob, fh)
        os.replace(tmp, self.cache_path)

    def _is_stale(self) -> bool:
        fetched = self.feeds.get("feodo", {}).get("fetched_at")
        if not fetched:
            return True
        age = _now() - datetime.fromisoformat(fetched)
        return age.total_seconds() > REFRESH_INTERVAL_HOURS * 3600

    def refresh(self, force: bool = False) -> dict:
        with self._lock:
            if not force and not self._is_stale():
                return self.summary()
            errors = {}
            # fast feeds first; save after each one so a slow feed never blocks the others
            for name, fetch in (("feodo", self._fetch_feodo), ("openphish", self._fetch_openphish),
                                ("urlhaus", self._fetch_urlhaus)):
                try:
                    fetch()
                except Exception as exc:
                    errors[name] = str(exc)[:200]
                    feed = self.feeds.setdefault(name, {"name": name, "count": 0})
                    feed["last_error"] = errors[name]
                if self.ready:
                    self._save_cache()
            return self.summary(errors=errors)

    def _fetch_feodo(self) -> None:
        resp = requests.get(FEODO_URL, timeout=HTTP_TIMEOUT, headers=_abusech_headers())
        resp.raise_for_status()
        rows = csv.reader(_strip_comments(resp.text))
        header = next(rows, None)
        c2 = {}
        for row in rows:
            if len(row) < 6:
                continue
            first_seen, dst_ip, dst_port, status, last_online, malware = row[:6]
            c2[dst_ip.strip()] = {
                "malware": malware.strip(),
                "port": dst_port.strip(),
                "status": status.strip(),
                "first_seen": first_seen.strip(),
            }
        self.c2_ips = c2
        self.feeds["feodo"] = {
            "name": "Feodo Tracker (Botnet C2)",
            "source": FEODO_URL,
            "count": len(c2),
            "fetched_at": _now().isoformat(),
        }

    def _fetch_urlhaus(self) -> None:
        key = os.getenv("ABUSECH_AUTH_KEY", "").strip()
        if not key:
            raise RuntimeError("нужен бесплатный ключ abuse.ch: ABUSECH_AUTH_KEY в файле .env")
        try:
            content = _download(URLHAUS_URL.format(key=key), max_seconds=90, max_bytes=60 * 1024 * 1024)
        except Exception as exc:  # never leak the key (it is part of the URL) into logs or the cache
            raise RuntimeError(str(exc).replace(key, "***")) from None
        if content[:2] == b"PK":  # some exports come zipped
            import zipfile
            with zipfile.ZipFile(io.BytesIO(content)) as zf:
                content = zf.read(zf.namelist()[0])
        text = content.decode("utf-8", "replace")
        rows = csv.reader(_strip_comments(text))
        hosts = {}
        for row in rows:
            if len(row) < 7:
                continue
            url, status, threat = row[2], row[3], row[5]
            host = urlparse(url).hostname
            if not host:
                continue
            host = host.lower()
            entry = hosts.setdefault(host, {"threat": threat.strip(), "status": status.strip(), "urls": []})
            if status.strip() == "online":
                entry["status"] = "online"
            key = _url_key(url)
            if key and len(entry["urls"]) < 200:
                entry["urls"].append(key)
        # keep phishing hosts from OpenPhish, replace URLhaus ones
        kept = {h: v for h, v in self.malicious_hosts.items() if v.get("source") == "openphish"}
        for v in hosts.values():
            v["source"] = "urlhaus"
        kept.update(hosts)
        self.malicious_hosts = kept
        self.feeds["urlhaus"] = {
            "name": "URLhaus (Malware URLs)",
            "source": URLHAUS_URL.format(key="***"),
            "count": len(hosts),
            "fetched_at": _now().isoformat(),
        }

    def _fetch_openphish(self) -> None:
        resp = requests.get(OPENPHISH_URL, timeout=HTTP_TIMEOUT)
        resp.raise_for_status()
        added = 0
        hosts = {h: v for h, v in self.malicious_hosts.items() if v.get("source") != "openphish"}
        for line in resp.text.splitlines():
            host = urlparse(line.strip()).hostname
            if not host:
                continue
            host = host.lower()
            key = _url_key(line.strip())
            if host not in hosts:
                hosts[host] = {"threat": "phishing", "status": "online", "source": "openphish", "urls": []}
                added += 1
            entry = hosts[host]
            if key and entry.get("source") == "openphish" and len(entry["urls"]) < 200:
                entry["urls"].append(key)
        self.malicious_hosts = hosts
        self.feeds["openphish"] = {
            "name": "OpenPhish (phishing URLs)",
            "source": OPENPHISH_URL,
            "count": added,
            "fetched_at": _now().isoformat(),
        }

    def lookup_ip(self, ip: str | None) -> dict | None:
        if not ip:
            return None
        hit = self.c2_ips.get(ip)
        if hit:
            return {
                "feed": "Feodo Tracker",
                "category": "botnet_c2",
                "malware": hit["malware"],
                "detail": f"Известный C2 {hit['malware']} ({hit['status']})",
            }
        host = self.malicious_hosts.get(ip)
        if host:
            return {
                "feed": "URLhaus",
                "category": "malware_host",
                "malware": host["threat"],
                "detail": f"Хост раздаёт {host['threat']}",
            }
        return None

    def lookup_host(self, host: str | None) -> dict | None:
        if not host:
            return None
        hit = self.malicious_hosts.get(host)
        if not hit:
            return None
        if hit.get("source") == "openphish":
            return {
                "feed": "OpenPhish",
                "category": "phishing_host",
                "malware": "phishing",
                "detail": "Адрес есть в базе активных фишинговых сайтов",
            }
        return {
            "feed": "URLhaus",
            "category": "malware_host",
            "malware": hit["threat"],
            "detail": f"Хост раздаёт {hit['threat']}",
        }

    def lookup_url(self, url: str | None) -> dict | None:
        """Check one link. On shared platforms (Discord, GitHub, Drive...) only the exact
        URL from the feed counts; elsewhere the host (or its parent domain) is enough."""
        key = _url_key(url or "")
        if not key:
            return None
        host = key.split("/", 1)[0]
        if is_shared_platform(host):
            hit = self.malicious_hosts.get(host)
            if not hit:
                return None
            for bad in hit.get("urls") or ():
                if key == bad or key.startswith(bad + "/"):
                    res = self.lookup_host(host)
                    res["detail"] += " (именно эта ссылка, а не весь сайт)"
                    return res
            return None
        found = self.lookup_host(host) or self.lookup_ip(host)
        if found:
            return found
        reg = _reg(host)
        if reg != host and not is_shared_platform(reg):
            return self.lookup_host(reg)
        return None

    def summary(self, errors: dict | None = None) -> dict:
        return {
            "ready": self.ready,
            "feeds": list(self.feeds.values()),
            "total_indicators": len(self.c2_ips) + len(self.malicious_hosts),
            "errors": errors or {},
        }


intel = ThreatIntel()
