"""Turn a raw .eml (or the manual form) into one normalized Message object."""
import html
import re
from dataclasses import dataclass, field
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser

URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'()\[\]{}]+"
    # bare domains like "kaspi-bonus.top/pay" (common in SMS) for zones we see in KZ phishing
    r"|(?<![@\w.-])[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.(?:kz|ru|com|net|org|info|top|xyz|site|online|shop|live|click|icu|buzz|cfd|sbs|cyou|store|app|me|io)\b(?:/[^\s<>\"'()]*)?",
    re.IGNORECASE)
MAX_ATTACHMENT_BYTES = 15 * 1024 * 1024


@dataclass
class Attachment:
    filename: str
    content_type: str
    data: bytes


@dataclass
class Link:
    href: str
    text: str = ""  # visible text of <a>, empty for plain-text links


@dataclass
class Message:
    subject: str = ""
    from_name: str = ""
    from_addr: str = ""
    reply_to: str = ""
    return_path: str = ""
    to: list[str] = field(default_factory=list)
    date: str = ""
    text: str = ""
    html: str = ""
    links: list[Link] = field(default_factory=list)
    attachments: list[Attachment] = field(default_factory=list)
    auth_results: dict = field(default_factory=dict)  # spf/dkim/dmarc -> pass/fail/...
    received: list[str] = field(default_factory=list)
    has_headers: bool = False
    source: str = "form"

    @property
    def from_domain(self) -> str:
        return self.from_addr.rsplit("@", 1)[-1].lower() if "@" in self.from_addr else ""

    @property
    def visible_text(self) -> str:
        return f"{self.subject}\n{self.text or html_to_text(self.html)}".strip()


class _LinkExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[Link] = []
        self.text_parts: list[str] = []
        self.forms: list[dict] = []
        self.password_inputs = 0
        self._href: str | None = None
        self._anchor_text: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag in ("script", "style"):
            self._skip += 1
        if tag == "a" and attrs.get("href"):
            self._href = attrs["href"].strip()
            self._anchor_text = []
        if tag == "form":
            self.forms.append({"action": (attrs.get("action") or "").strip(), "method": attrs.get("method", "get")})
        if tag == "input" and (attrs.get("type") or "").lower() == "password":
            self.password_inputs += 1
        if tag in ("br", "p", "div", "tr", "li"):
            self.text_parts.append("\n")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        if tag == "a" and self._href is not None:
            self.links.append(Link(href=self._href, text=" ".join("".join(self._anchor_text).split())))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text_parts.append(data)
        if self._href is not None:
            self._anchor_text.append(data)


def parse_html(markup: str) -> _LinkExtractor:
    parser = _LinkExtractor()
    try:
        parser.feed(markup or "")
        parser.close()
    except Exception:
        pass
    return parser


def html_to_text(markup: str) -> str:
    text = "".join(parse_html(markup).text_parts)
    return re.sub(r"\n\s*\n+", "\n\n", html.unescape(text)).strip()


def _plain_links(text: str) -> list[Link]:
    return [Link(href=m.group(0).rstrip(".,;:!?")) for m in URL_RE.finditer(text or "")]


def _dedupe(links: list[Link]) -> list[Link]:
    seen, out = set(), []
    for link in links:
        key = (link.href, link.text)
        if link.href and key not in seen:
            seen.add(key)
            out.append(link)
    return out


AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.IGNORECASE)


def _auth_results(msg) -> dict:
    results: dict[str, str] = {}
    for header in msg.get_all("Authentication-Results", []) or []:
        for key, value in AUTH_RE.findall(str(header)):
            results.setdefault(key.lower(), value.lower())
    spf = msg.get("Received-SPF")
    if spf and "spf" not in results:
        results["spf"] = str(spf).split()[0].lower()
    return results


def _decode_part(part) -> str:
    try:
        return part.get_content()
    except (LookupError, KeyError, UnicodeError, AssertionError):
        payload = part.get_payload(decode=True) or b""
        return payload.decode("utf-8", "replace")


def from_eml(raw: bytes) -> Message:
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    name, addr = parseaddr(str(msg.get("From", "")))
    message = Message(
        subject=str(msg.get("Subject", "") or ""),
        from_name=name.strip(),
        from_addr=addr.strip().lower(),
        reply_to=parseaddr(str(msg.get("Reply-To", "")))[1].lower(),
        return_path=parseaddr(str(msg.get("Return-Path", "")))[1].lower(),
        to=[a for _, a in getaddresses([str(v) for v in msg.get_all("To", []) or []]) if a],
        date=str(msg.get("Date", "") or ""),
        auth_results=_auth_results(msg),
        received=[str(v) for v in msg.get_all("Received", []) or []],
        has_headers=True,
        source="eml",
    )

    text_parts, html_parts = [], []
    for part in msg.walk():
        if part.is_multipart():
            continue
        disposition = part.get_content_disposition()
        filename = part.get_filename()
        ctype = part.get_content_type()
        if disposition == "attachment" or filename:
            data = part.get_payload(decode=True) or b""
            message.attachments.append(
                Attachment(filename=filename or "без_имени", content_type=ctype, data=data[:MAX_ATTACHMENT_BYTES])
            )
        elif ctype == "text/plain":
            text_parts.append(_decode_part(part))
        elif ctype == "text/html":
            html_parts.append(_decode_part(part))

    message.text = "\n".join(text_parts).strip()
    message.html = "\n".join(html_parts).strip()
    links = parse_html(message.html).links if message.html else []
    links += _plain_links(message.text)
    message.links = _dedupe(links)
    return message


def from_form(subject: str = "", sender: str = "", body: str = "", url: str = "") -> Message:
    name, addr = parseaddr(sender or "")
    if not addr and "@" not in (sender or ""):
        name, addr = sender or "", ""
    looks_html = bool(re.search(r"<(a|html|body|div|p)\b", body or "", re.IGNORECASE))
    message = Message(
        subject=subject or "",
        from_name=name.strip(),
        from_addr=addr.strip().lower(),
        text="" if looks_html else (body or ""),
        html=body if looks_html else "",
        source="form",
    )
    links = parse_html(message.html).links if looks_html else []
    links += _plain_links(message.text)
    if url and url.strip():
        links.append(Link(href=url.strip()))
    message.links = _dedupe(links)
    return message
