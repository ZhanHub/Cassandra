import argparse
import sys
import time

from . import firewall, metrics, network
from .client import VERSION, Client


def _event_collector():
    if sys.platform == "darwin":
        from . import logs_macos
        return logs_macos.collect, "macOS unified log"
    if sys.platform.startswith("win"):
        from . import logs_windows
        return logs_windows.collect, "Windows Event Log"
    return None, None


def _line_collector():
    if sys.platform.startswith("linux"):
        from . import logs_linux
        return logs_linux.collect_lines, "Linux journald/auth.log"
    return None, None


def _log_key(event: dict) -> str:
    return f"{event.get('timestamp')}|{event.get('event_type')}|{(event.get('raw') or '')[:80]}"


class Seen:
    """Память уже отправленного, чтобы перекрывающиеся окна чтения не дублировали события."""

    def __init__(self, limit: int = 20_000):
        self.limit = limit
        self.keys: set[str] = set()

    def fresh(self, items, key):
        out = []
        for item in items:
            k = key(item)
            if k not in self.keys:
                self.keys.add(k)
                out.append(item)
        if len(self.keys) > self.limit:
            self.keys.clear()
        return out


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="cassandra-agent",
        description="Cassandra agent: журналы безопасности, сетевые соединения, пульс устройства, применение блокировок",
    )
    parser.add_argument("--server", help="адрес сервера Cassandra, например https://siem.example.kz")
    parser.add_argument("--token", help="токен агента (или переменная PHANTOM_AGENT_TOKEN)")
    parser.add_argument("--follow", action="store_true", help="работать постоянно")
    parser.add_argument("--interval", type=int, default=20, help="пауза между проходами, сек")
    parser.add_argument("--window", type=int, default=300, help="сколько секунд журналов читать за проход")
    parser.add_argument("--dry-run", action="store_true", help="печатать события, ничего не отправляя")
    parser.add_argument("--no-network", action="store_true", help="не собирать сетевые соединения")
    parser.add_argument("--no-logs", action="store_true", help="не собирать журналы")
    parser.add_argument("--enforce-blocks", action="store_true", help="применять блокировки сервера на firewall (нужны права root/администратора)")
    parser.add_argument("--version", action="version", version=f"cassandra-agent {VERSION}")
    args = parser.parse_args()

    client = Client(server=args.server, token=args.token)
    event_collect, event_source = (None, None) if args.no_logs else _event_collector()
    line_collect, line_source = (None, None) if args.no_logs else _line_collector()
    target = "stdout (dry-run)" if args.dry_run else client.server
    print(f"[cassandra-agent {VERSION}] сервер: {target} | журналы: {event_source or line_source or 'выкл'} | "
          f"сеть: {'выкл' if args.no_network else 'вкл'} | блокировки: {'вкл' if args.enforce_blocks else 'выкл'}")

    net_seen, log_seen, line_seen = Seen(), Seen(), Seen()

    def run_pass() -> None:
        if not args.dry_run:
            client.heartbeat(metrics.collect())
            delivered = client.flush_queue()
            if delivered:
                print(f"досланы из очереди: {delivered}")
        sent = 0
        if not args.no_network:
            sent += client.send_events(net_seen.fresh(network.collect(), network.dedup_key), args.dry_run)
        if event_collect:
            sent += client.send_events(log_seen.fresh(event_collect(args.window), _log_key), args.dry_run)
        if line_collect:
            sent += client.send_lines(line_seen.fresh(line_collect(args.window), lambda line: line), args.dry_run)
        if args.enforce_blocks and not args.dry_run:
            ips = client.blocklist()
            if ips is not None:
                applied = firewall.apply(ips, client.server)
                print(f"блокировок на firewall: {applied}")
        print(f"отправлено: {sent}")

    run_pass()
    while args.follow:
        time.sleep(max(args.interval, 5))
        run_pass()


if __name__ == "__main__":
    main()
