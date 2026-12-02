"""Layer 2: links (plus threat-intel lookups for them)."""
from urllib.parse import unquote, urlparse

from . import domains
from .evidence import Evidence, combine
from .message import URL_RE, Link

CREDENTIAL_WORDS = ("login", "signin", "verify", "account", "password", "secure", "update",
                    "confirm", "wallet", "bonus", "prize", "auth", "oauth", "kabinet", "vhod")
FILE_SHARE_HOSTS = {"docs.google.com", "forms.gle", "drive.google.com", "telegra.ph", "firebaseapp.com",
                    "web.app", "pages.dev", "netlify.app", "github.io", "glitch.me", "000webhostapp.com",
                    "workers.dev", "blogspot.com", "sites.google.com", "notion.site"}


def _parse(href: str):
    target = href if "://" in href else f"http://{href}"
    try:
        return urlparse(target)
    except ValueError:
        return None


def _host_of_text(text: str) -> str | None:
    """If the visible text of a link itself looks like a URL/domain, return its host."""
    text = (text or "").strip().rstrip("/.,;:")
    match = URL_RE.fullmatch(text) if text else None
    if not match:
        return None  # a sentence that merely mentions a site ("статьи Executive.ru") is not a URL
    candidate = match.group(0)
    parsed = _parse(candidate)
    return (parsed.hostname or "").lower() if parsed else None


def analyze_link(link: Link, intel=None, trusted: set | None = None) -> tuple[dict, list[Evidence]]:
    href = link.href.strip()
    out: list[Evidence] = []
    if href.lower().startswith(("mailto:", "tel:", "sms:", "cid:", "#")):
        return {"url": href, "text": link.text, "host": "", "domain": "", "official": False, "skip": True}, out
    parsed = _parse(href)
    info = {"url": href, "text": link.text, "host": "", "domain": "", "official": False}
    if parsed is None or not parsed.hostname:
        return info, out

    host = parsed.hostname.lower()
    shown_host = domains.decode_host(host)
    reg = domains.registered_domain(host)
    official = domains.is_official(host) or reg in (trusted or set())
    info.update(host=shown_host, domain=reg, official=official)
    proof = href if len(href) <= 160 else href[:157] + "..."

    if parsed.scheme in ("javascript", "data"):
        out.append(Evidence("links", "Ссылка запускает код", 60, "Схема javascript:/data: в ссылке.", proof))

    if domains.is_ip(host):
        out.append(Evidence("links", "Ссылка ведёт на IP-адрес вместо домена", 30,
                            "Настоящие организации используют доменные имена.", proof))

    if "@" in (parsed.netloc or ""):
        out.append(Evidence("links", "Символ @ в адресе ссылки", 35,
                            f"Всё до @ браузер игнорирует, реальный сайт — {shown_host}.", proof))

    imp = domains.impersonated_brand(host)
    if imp:
        out.append(Evidence("links", "Ссылка на сайт-двойник", 60, imp[1], proof, tags=["lookalike"]))
    elif domains.is_mixed_script(host):
        out.append(Evidence("links", "В домене ссылки смешаны алфавиты", 35,
                            f"Настоящий вид домена: {shown_host}. Буквы разных алфавитов в одном слове — "
                            "приём для подделки известных адресов.", proof))
    elif domains.has_non_ascii(host) or "xn--" in host:
        out.append(Evidence("links", "Домен на национальном алфавите", 5,
                            f"Настоящий вид домена: {shown_host}. Такие домены законны, но проверьте, что сайт тот, который вы ждёте.",
                            proof))

    # visible text "https://kaspi.kz" but the link goes somewhere else
    text_host = _host_of_text(link.text)
    if text_host and domains.registered_domain(text_host) != reg:
        out.append(Evidence("links", "Текст ссылки не совпадает с реальным адресом", 50,
                            f"На экране «{link.text}», а ведёт на {shown_host}.", proof, tags=["mismatch"]))

    if reg in domains.SHORTENERS:
        out.append(Evidence("links", "Сокращённая ссылка", 20,
                            "Сокращатель прячет настоящий адрес назначения.", proof))

    if any(host == h or host.endswith("." + h) for h in FILE_SHARE_HOSTS):
        out.append(Evidence("links", "Ссылка на бесплатный хостинг или форму", 15,
                            f"{shown_host}: мошенники размещают фейковые страницы на сервисах с хорошей репутацией.",
                            proof))

    if domains.tld(host) in domains.SUSPICIOUS_TLDS and not official:
        out.append(Evidence("links", "Домен в зоне, популярной у мошенников", 15,
                            f"Зона .{domains.tld(host)}", proof))

    path = unquote(f"{parsed.path}?{parsed.query}").lower()
    words = [w for w in CREDENTIAL_WORDS if w in path or w in host]
    if words and not official:
        out.append(Evidence("links", "Ссылка ведёт на страницу входа или подтверждения", 10 + 5 * min(len(words), 3),
                            "Слова в адресе: " + ", ".join(words), proof))

    if host.count(".") >= 4 and not official:
        out.append(Evidence("links", "Слишком много поддоменов", 10,
                            "Длинная цепочка поддоменов маскирует настоящий домен.", proof))

    if parsed.port and parsed.port not in (80, 443):
        out.append(Evidence("links", "Нестандартный порт", 10, f"Порт {parsed.port}", proof))

    if parsed.scheme == "http" and words and not official:
        out.append(Evidence("links", "Страница входа без шифрования (http)", 10,
                            "Данные отправятся открытым текстом.", proof))

    if intel is not None:
        if hasattr(intel, "lookup_url"):
            hit = intel.lookup_url(link.href)
        else:
            hit = intel.lookup_host(host) or intel.lookup_host(reg) or intel.lookup_ip(host)
        if hit:
            out.append(Evidence("intel", "Адрес найден в базе угроз", 80,
                                f"{hit['detail']} [{hit['feed']}]", proof, tags=["threat_intel"]))
            info["intel"] = hit

    if official and not out:
        info["note"] = "официальный домен"
    return info, out


def check(links: list[Link], intel=None, limit: int = 40, trusted: set | None = None) -> tuple[list[dict], list[Evidence]]:
    infos, evidence = [], []
    for link in links[:limit]:
        info, items = analyze_link(link, intel, trusted)
        if info.get("skip"):
            continue
        info["risk"] = combine(items)[0] if items else 0
        infos.append(info)
        evidence.extend(items)
    return infos, _collapse(evidence)


def _collapse(evidence: list[Evidence]) -> list[Evidence]:
    """Same finding on many links -> keep one item, mention the count."""
    grouped: dict[tuple, Evidence] = {}
    counts: dict[tuple, int] = {}
    for item in evidence:
        key = (item.layer, item.title, item.detail)
        counts[key] = counts.get(key, 0) + 1
        grouped.setdefault(key, item)
    out = []
    for key, item in grouped.items():
        if counts[key] > 1:
            item.detail = f"{item.detail} (ссылок: {counts[key]})"
        out.append(item)
    return out
