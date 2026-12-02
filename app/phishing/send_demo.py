"""Send .eml letters to the Phantom mail gateway over SMTP.

    python -m app.phishing.send_demo                       # all demo letters (samples/emails)
    python -m app.phishing.send_demo --file samples/emails/02_phish_kaspi_link.eml
    python -m app.phishing.send_demo --dir "..\\phishing_pot-main\\phishing_pot-main\\email" --limit 10
    python -m app.phishing.send_demo --host 192.168.1.20   # gateway on another computer

The gateway answers every letter with its verdict, which is printed here.
"""
import argparse
import os
import random
import smtplib
import sys
import time
from email.utils import parseaddr

DEFAULT_DIR = os.path.join("samples", "emails")


def envelope_from(raw: bytes) -> str:
    for line in raw.split(b"\n", 200):
        if line.lower().startswith(b"from:"):
            addr = parseaddr(line[5:].decode("utf-8", "replace").strip())[1]
            if addr:
                return addr
        if not line.strip():
            break
    return "sender@example.com"


def send(raw: bytes, host: str, port: int, to: str) -> str:
    with smtplib.SMTP(host, port, timeout=60) as smtp:
        smtp.ehlo("phantom-demo")
        smtp.mail(envelope_from(raw))
        smtp.rcpt(to)
        code, reply = smtp.data(raw)
    return f"{code} {reply.decode('utf-8', 'replace')}"


def main():
    parser = argparse.ArgumentParser(description="Send .eml letters to the Phantom mail gateway")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=int(os.getenv("PHANTOM_SMTP_PORT", "2525")))
    parser.add_argument("--to", default="student@aues.kz", help="recipient address")
    parser.add_argument("--file", help="send one .eml file")
    parser.add_argument("--dir", default=DEFAULT_DIR, help="send all .eml files from a folder")
    parser.add_argument("--limit", type=int, default=0, help="random sample from --dir (0 = all)")
    parser.add_argument("--delay", type=float, default=1.0, help="seconds between letters (for the demo)")
    args = parser.parse_args()

    if args.file:
        files = [args.file]
    else:
        names = sorted(f for f in os.listdir(args.dir) if f.lower().endswith(".eml"))
        if args.limit and len(names) > args.limit:
            names = random.sample(names, args.limit)
        files = [os.path.join(args.dir, n) for n in names]

    if not files:
        print("No .eml files found.")
        return 1

    print(f"Sending {len(files)} letter(s) to {args.host}:{args.port}\n")
    for path in files:
        with open(path, "rb") as fh:
            raw = fh.read()
        try:
            reply = send(raw, args.host, args.port, args.to)
        except (OSError, smtplib.SMTPException) as exc:
            print(f"  {os.path.basename(path)}: ERROR {exc}")
            print("\nIs Phantom running? The gateway starts together with run.bat.")
            return 1
        print(f"  {os.path.basename(path):45s} -> {reply}")
        time.sleep(args.delay)
    print(f"\nOpen http://127.0.0.1:{os.getenv('PHANTOM_PORT', '8080')}/mail to see Inbox and Quarantine.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
