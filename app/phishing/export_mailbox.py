"""Export the last N letters of a connected mailbox into a local training folder.

    python -m app.phishing.export_mailbox --count 800

Uses the mailbox that is already connected on the «Почта» page
(data/mail/accounts.json). Read-only: the Inbox is opened with EXAMINE and
letters are fetched with BODY.PEEK, so nothing is moved, deleted or marked
as read. Only the Inbox is exported (not Spam).

The letters are saved as .eml files into data/train/legit/ on this computer.
They are personal data: the data/ folder is in .gitignore and never leaves
the laptop. They are only used by app.phishing.train as examples of normal
mail; the trained model stores numbers, not the text of the letters.
Running it again only downloads letters that are not in the folder yet.
"""
import argparse
import os
import sys
import time

from .imap_sync import AccountStore, _all_uids, _connect, _fetch, _friendly_error
from .mailbox import MAIL_DIR

DEFAULT_OUT = os.path.join("data", "train", "legit")


def main():
    parser = argparse.ArgumentParser(description="Export recent Inbox letters for training (read-only)")
    parser.add_argument("--count", type=int, default=800, help="how many latest letters to export")
    parser.add_argument("--email", help="which connected mailbox (default: the first one)")
    parser.add_argument("--out", default=DEFAULT_OUT)
    args = parser.parse_args()

    accounts = AccountStore(MAIL_DIR).all()
    if args.email:
        accounts = [a for a in accounts if a["email"].lower() == args.email.lower()]
    if not accounts:
        print("Нет подключённого ящика. Подключите его на странице «Почта» в Phantom и повторите.")
        sys.exit(1)
    account = accounts[0]
    print(f"Ящик: {account['email']} ({account.get('provider')}), только чтение, папка «Входящие»")

    try:
        conn = _connect(account["host"], account.get("port", 993), account["email"], account["password"])
    except Exception as exc:
        print("Не удалось подключиться:", _friendly_error(exc, account.get("provider", "")))
        sys.exit(1)

    os.makedirs(args.out, exist_ok=True)
    saved = skipped = failed = 0
    started = time.time()
    try:
        uids = _all_uids(conn)[-max(1, args.count):]
        print(f"Во «Входящих» берём последние {len(uids)} писем -> {args.out}")
        for i, uid in enumerate(reversed(uids), 1):
            path = os.path.join(args.out, f"{uid}.eml")
            if os.path.exists(path):
                skipped += 1
            else:
                try:
                    raw = _fetch(conn, uid)
                except Exception:
                    raw = None
                if raw:
                    with open(path, "wb") as fh:
                        fh.write(raw)
                    saved += 1
                else:
                    failed += 1
            if i % 50 == 0 or i == len(uids):
                print(f"  {i}/{len(uids)}  ({time.time() - started:.0f} с)")
    finally:
        try:
            conn.logout()
        except Exception:
            pass

    total = len([f for f in os.listdir(args.out) if f.endswith(".eml")])
    print(f"\nГотово: новых {saved}, уже были {skipped}, не удалось {failed}. Всего в папке: {total}.")
    print("Дальше: python -m app.phishing.train --eml-legit data\\train\\legit --eml-phish <папка Phishing Pot> ...")


if __name__ == "__main__":
    main()
