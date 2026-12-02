import argparse
import sys
import time

from . import network
from .client import INGEST_URL, post_events


def _log_collector():
    if sys.platform == "darwin":
        from . import logs_macos
        return logs_macos.collect, "macOS unified log"
    if sys.platform.startswith("win"):
        from . import logs_windows
        return logs_windows.collect, "Windows Security log"
    return None, None


def _log_key(event: dict) -> str:
    return f"{event.get('timestamp')}|{event.get('event_type')}|{(event.get('raw') or '')[:80]}"


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="agent",
        description="Phantom collector — ships real host telemetry (network + auth logs) to /ingest",
    )
    parser.add_argument("--follow", action="store_true", help="keep polling, otherwise single pass")
    parser.add_argument("--interval", type=int, default=20, help="seconds between passes in follow mode")
    parser.add_argument("--window", type=int, default=300, help="seconds of logs to read per pass")
    parser.add_argument("--dry-run", action="store_true", help="print events instead of sending")
    parser.add_argument("--no-network", action="store_true", help="skip network connections")
    parser.add_argument("--no-logs", action="store_true", help="skip system auth logs")
    args = parser.parse_args()

    log_collect, log_source = (None, None) if args.no_logs else _log_collector()
    if not args.no_logs and log_collect is None:
        print(f"system log collector not available on platform '{sys.platform}', shipping network only",
              file=sys.stderr)

    target = "stdout (dry-run)" if args.dry_run else INGEST_URL
    print(f"[Phantom agent] target: {target} | logs: {log_source or 'off'} | "
          f"network: {'off' if args.no_network else 'on'}")

    net_seen: set[str] = set()
    log_seen: set[str] = set()

    def run_pass() -> None:
        sent = 0
        observed = 0
        if not args.no_network:
            fresh = []
            for event in network.collect():
                key = network.dedup_key(event)
                if key in net_seen:
                    continue
                net_seen.add(key)
                fresh.append(event)
            observed += len(fresh)
            sent += post_events(fresh, args.dry_run)
        if log_collect:
            fresh = []
            for event in log_collect(args.window):
                key = _log_key(event)
                if key in log_seen:
                    continue
                log_seen.add(key)
                fresh.append(event)
            observed += len(fresh)
            sent += post_events(fresh, args.dry_run)
        print(f"{observed} new events -> {sent} {'printed' if args.dry_run else 'ingested'}")

    run_pass()
    if not args.follow:
        return
    while True:
        time.sleep(args.interval)
        run_pass()


if __name__ == "__main__":
    main()
