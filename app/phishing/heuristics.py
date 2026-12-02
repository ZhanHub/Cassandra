import ipaddress
import re
from urllib.parse import urlparse

OFFICIAL_DOMAINS = [
    "kaspi.kz", "halykbank.kz", "bcc.kz", "forte.kz",
    "jusan.kz", "egov.kz", "post.kz", "gmail.com", "outlook.com",
]

BRAND_NAMES = ["kaspi", "halyk", "egov", "bcc", "forte", "jusan"]

SUSPICIOUS_WORDS = [
    "login", "verify", "password", "account", "secure",
    "update", "bonus", "prize", "confirm", "wallet",
]

SHORTENERS = ["bit.ly", "tinyurl.com", "cutt.ly", "goo.gl", "t.co", "is.gd"]

URL_RE = re.compile(r"https?://[^\s<>\"')]+", re.IGNORECASE)


def extract_links(text: str) -> list[str]:
    return URL_RE.findall(text or "")


def get_domain(url: str) -> str:
    target = url if "://" in url else f"http://{url}"
    netloc = urlparse(target).netloc.lower()
    netloc = netloc.split("@")[-1].split(":")[0]
    parts = [p for p in netloc.split(".") if p]
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return netloc


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def _heuristic_score(url: str) -> tuple[int, list[str]]:
    score = 0
    reasons = []
    parsed = urlparse(url if "://" in url else f"http://{url}")
    host = parsed.netloc.split(":")[0]

    try:
        ipaddress.ip_address(host)
        score += 10
        reasons.append("ссылка ведёт на IP-адрес вместо домена")
    except ValueError:
        pass

    if len(url) > 75:
        score += 5
        reasons.append("слишком длинная ссылка")

    low = url.lower()
    hits = [w for w in SUSPICIOUS_WORDS if w in low]
    if hits:
        score += 5 * len(hits)
        reasons.append("подозрительные слова в ссылке: " + ", ".join(hits))

    if get_domain(url) in SHORTENERS:
        score += 10
        reasons.append("используется сокращатель ссылок")

    if "xn--" in host.lower():
        score += 10
        reasons.append("возможная IDN/Punycode-атака")

    return min(score, 30), reasons


def _impersonation_score(domain: str) -> tuple[int, list[str]]:
    score = 0
    reasons = []
    label = domain.split(".")[0]

    for official in OFFICIAL_DOMAINS:
        distance = levenshtein(domain, official)
        if 0 < distance <= 2:
            score += 10
            reasons.append(f"домен похож на официальный {official}, но это {domain}")
            break

    for brand in BRAND_NAMES:
        if domain == f"{brand}.kz":
            continue
        if brand in domain:
            score += 10
            reasons.append(f"имя бренда {brand} в чужом домене")
            break
        if levenshtein(label[: len(brand)], brand) == 1:
            score += 10
            reasons.append(f"домен имитирует бренд {brand}")
            break

    return min(score, 20), reasons


def analyze_url(url: str) -> dict:
    domain = get_domain(url)
    base_score, base_reasons = _heuristic_score(url)
    imp_score, imp_reasons = _impersonation_score(domain)
    return {
        "url": url,
        "domain": domain,
        "score": min(base_score + imp_score, 40),
        "reasons": base_reasons + imp_reasons,
    }
