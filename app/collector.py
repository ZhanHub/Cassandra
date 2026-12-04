"""Встроенный сборщик телеметрии хоста (реальное время, без отдельного процесса).

Запускается демон-потоком при старте приложения и каждые несколько секунд
снимает с локальной машины сетевые соединения (lsof / psutil) и системные
логи аутентификации (macOS unified log / Windows Security log), прогоняя их
через тот же конвейер, что и /ingest. Благодаря этому достаточно запустить
сервер — и события собственного Mac идут в «События» в реальном времени.

Управление через окружение:
  PHANTOM_LOCAL_AGENT     1/0  — включить встроенный сбор (по умолчанию вкл. на macOS/Windows)
  PHANTOM_LOCAL_INTERVAL  сек  — период опроса (по умолчанию 5)
  PHANTOM_LOCAL_WINDOW    сек  — окно чтения логов за проход (по умолчанию 45)
  PHANTOM_LOCAL_NETWORK   1/0  — собирать сетевые соединения (по умолчанию вкл.)
  PHANTOM_LOCAL_LOGS      1/0  — собирать системные логи (по умолчанию вкл.)
"""

import os
import sys
import threading
import time
from datetime import datetime

from .db import SessionLocal
from . import models
from .pipeline import process_event

_started = False


def _enabled_default() -> str:
    return "1" if (sys.platform == "darwin" or sys.platform.startswith("win")) else "0"


def _flag(name: str, default: str) -> bool:
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes", "on")


def _log_collector():
    if sys.platform == "darwin":
        from agent import logs_macos
        return logs_macos.collect
    if sys.platform.startswith("win"):
        from agent import logs_windows
        return logs_windows.collect
    return None


def _net_key(evt: dict) -> str:
    extra = evt.get("extra") or {}
    return f"{extra.get('process')}|{evt.get('dst_ip')}:{extra.get('remote_port')}"


def _log_key(evt: dict) -> str:
    return f"{evt.get('timestamp')}|{evt.get('event_type')}|{(evt.get('raw') or '')[:80]}"


def _to_event(spec: dict) -> models.Event:
    fields = dict(
        source=spec.get("source"),
        host=spec.get("host"),
        user=spec.get("user"),
        src_ip=spec.get("src_ip"),
        dst_ip=spec.get("dst_ip"),
        event_type=spec.get("event_type"),
        raw=spec.get("raw"),
        extra=spec.get("extra"),
        severity=1,
    )
    ts = spec.get("timestamp")
    if isinstance(ts, str):
        try:
            fields["timestamp"] = datetime.fromisoformat(ts)
        except ValueError:
            pass
    return models.Event(**fields)


def _loop(interval: int, window: int, do_net: bool, do_logs: bool) -> None:
    from agent import network

    refresh = max(int(os.getenv("PHANTOM_LOCAL_REFRESH", "45")), interval)
    log_collect = _log_collector() if do_logs else None
    net_seen: dict[str, float] = {}
    log_seen: set[str] = set()

    while True:
        db = SessionLocal()
        try:
            if do_net:
                now = time.time()
                for spec in network.collect():
                    key = _net_key(spec)
                    last = net_seen.get(key)
                    if last is not None and now - last < refresh:
                        continue
                    net_seen[key] = now
                    process_event(db, _to_event(spec))
            if log_collect:
                for spec in log_collect(window):
                    key = _log_key(spec)
                    if key in log_seen:
                        continue
                    log_seen.add(key)
                    process_event(db, _to_event(spec))
        except Exception:
            db.rollback()
        finally:
            db.close()
        if len(net_seen) > 5000:
            net_seen.clear()
        if len(log_seen) > 5000:
            log_seen.clear()
        time.sleep(interval)


def start_collector() -> None:
    global _started
    if _started:
        return
    if not _flag("PHANTOM_LOCAL_AGENT", _enabled_default()):
        return

    interval = max(int(os.getenv("PHANTOM_LOCAL_INTERVAL", "5")), 2)
    window = max(int(os.getenv("PHANTOM_LOCAL_WINDOW", "45")), interval)
    do_net = _flag("PHANTOM_LOCAL_NETWORK", "1")
    do_logs = _flag("PHANTOM_LOCAL_LOGS", "1")
    if not (do_net or do_logs):
        return

    _started = True
    thread = threading.Thread(
        target=_loop,
        args=(interval, window, do_net, do_logs),
        daemon=True,
        name="host-collector",
    )
    thread.start()
    print(f"[Cassandra] локальный сборщик запущен: интервал {interval}s, "
          f"сеть {'on' if do_net else 'off'}, логи {'on' if do_logs else 'off'}")
