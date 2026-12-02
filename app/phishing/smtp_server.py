"""Minimal SMTP server on the Python standard library (asyncio).

Implements what a mail gateway needs to receive mail: EHLO/HELO, MAIL FROM,
RCPT TO, DATA (with dot-unstuffing), RSET, NOOP, QUIT. No AUTH, no STARTTLS,
no relaying of its own — every accepted message is handed to a callback.

It runs in a background thread with its own event loop, so it can live
inside the Phantom web process and start from the same run.bat.
"""
import asyncio
import logging
import re
import threading

log = logging.getLogger("phantom.smtp")

ADDR_RE = re.compile(r"<([^>]*)>")
MAX_LINE = 4096
MAX_RECIPIENTS = 100
IDLE_TIMEOUT = 120


def _addr(arg: str) -> str:
    match = ADDR_RE.search(arg)
    value = match.group(1) if match else arg.split(":", 1)[-1]
    return value.strip().split()[0] if value.strip() else ""


class SMTPServer:
    def __init__(self, handler, host: str = "127.0.0.1", port: int = 2525,
                 hostname: str = "phantom.local", max_bytes: int = 25 * 1024 * 1024):
        """handler(mail_from, rcpt_tos, data_bytes, peer) -> str  (text for the 250 reply)"""
        self.handler = handler
        self.host, self.port, self.hostname, self.max_bytes = host, port, hostname, max_bytes
        self.loop: asyncio.AbstractEventLoop | None = None
        self.server = None
        self.thread: threading.Thread | None = None
        self.error: str | None = None
        self.started = threading.Event()

    # ---------- lifecycle ----------
    def start(self) -> bool:
        self.thread = threading.Thread(target=self._run, name="phantom-smtp", daemon=True)
        self.thread.start()
        self.started.wait(timeout=5)
        return self.server is not None

    def _run(self):
        self.loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.loop)
        try:
            self.server = self.loop.run_until_complete(
                asyncio.start_server(self._client, self.host, self.port, limit=MAX_LINE * 4))
            log.warning("Phantom mail gateway listening on %s:%s", self.host, self.port)
        except OSError as exc:
            self.error = str(exc)
            log.error("Mail gateway could not start on %s:%s: %s", self.host, self.port, exc)
            self.started.set()
            return
        self.started.set()
        try:
            self.loop.run_forever()
        finally:
            self.server.close()
            self.loop.run_until_complete(self.server.wait_closed())
            self.loop.close()

    def stop(self):
        if self.loop and self.loop.is_running():
            self.loop.call_soon_threadsafe(self.loop.stop)

    # ---------- protocol ----------
    async def _client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        peer = writer.get_extra_info("peername")
        peer_ip = peer[0] if peer else "?"

        async def send(line: str):
            writer.write((line + "\r\n").encode("utf-8", "replace"))
            await writer.drain()

        async def readline() -> bytes | None:
            try:
                line = await asyncio.wait_for(reader.readline(), timeout=IDLE_TIMEOUT)
            except (asyncio.TimeoutError, ConnectionError, ValueError):
                return None
            return line or None

        mail_from: str | None = None
        rcpts: list[str] = []
        await send(f"220 {self.hostname} ESMTP Phantom Mail Gateway")
        try:
            while True:
                raw = await readline()
                if raw is None:
                    break
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                verb, _, arg = line.partition(" ")
                verb = verb.upper()

                if verb == "EHLO":
                    mail_from, rcpts = None, []
                    await send(f"250-{self.hostname} hello {arg or peer_ip}")
                    await send(f"250-SIZE {self.max_bytes}")
                    await send("250-8BITMIME")
                    await send("250 HELP")
                elif verb == "HELO":
                    mail_from, rcpts = None, []
                    await send(f"250 {self.hostname}")
                elif verb == "MAIL" and arg.upper().startswith("FROM:"):
                    mail_from, rcpts = _addr(arg), []
                    await send("250 2.1.0 Sender OK")
                elif verb == "RCPT" and arg.upper().startswith("TO:"):
                    if mail_from is None:
                        await send("503 5.5.1 Need MAIL FROM first")
                    elif len(rcpts) >= MAX_RECIPIENTS:
                        await send("452 4.5.3 Too many recipients")
                    else:
                        rcpts.append(_addr(arg))
                        await send("250 2.1.5 Recipient OK")
                elif verb == "DATA":
                    if mail_from is None or not rcpts:
                        await send("503 5.5.1 Need MAIL FROM and RCPT TO first")
                        continue
                    await send("354 End data with <CR><LF>.<CR><LF>")
                    data, too_big = await self._read_data(readline)
                    if data is None:
                        break
                    if too_big:
                        await send("552 5.3.4 Message too big")
                    else:
                        try:
                            reply = await asyncio.get_running_loop().run_in_executor(
                                None, self.handler, mail_from, list(rcpts), data, peer_ip)
                            await send(f"250 2.0.0 {reply}")
                        except Exception:
                            log.exception("mail handler failed")
                            await send("451 4.3.0 Local error while scanning message")
                    mail_from, rcpts = None, []
                elif verb == "RSET":
                    mail_from, rcpts = None, []
                    await send("250 2.0.0 OK")
                elif verb == "NOOP":
                    await send("250 2.0.0 OK")
                elif verb == "QUIT":
                    await send("221 2.0.0 Bye")
                    break
                elif verb == "VRFY":
                    await send("252 2.5.2 Cannot VRFY user")
                elif verb in ("STARTTLS", "AUTH"):
                    await send("502 5.5.1 Not implemented")
                else:
                    await send("500 5.5.2 Command not recognized")
        except ConnectionError:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _read_data(self, readline):
        chunks, size, too_big = [], 0, False
        while True:
            raw = await readline()
            if raw is None:
                return None, False
            if raw in (b".\r\n", b".\n"):
                break
            if raw.startswith(b"."):  # dot-unstuffing (RFC 5321 4.5.2)
                raw = raw[1:]
            size += len(raw)
            if size > self.max_bytes:
                too_big = True
                continue
            chunks.append(raw)
        return b"".join(chunks), too_big
