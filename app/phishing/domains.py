"""Domain helpers: registered-domain extraction, official KZ brands, lookalike detection.

Works fully offline: the public-suffix subset below covers the zones we meet in
Kazakhstan / CIS mail. Unknown zones fall back to "last two labels".
"""
import ipaddress
import unicodedata

from .heuristics import levenshtein

MULTI_PART_SUFFIXES = {
    "com.kz", "gov.kz", "edu.kz", "org.kz", "net.kz", "mil.kz",
    "com.ru", "org.ru", "net.ru", "spb.ru", "msk.ru",
    "com.ua", "org.ua", "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.tr", "com.cn", "com.br", "co.jp", "com.au", "co.in",
}

# brand keyword -> official registered domains
OFFICIAL_BRANDS = {
    "kaspi": {"kaspi.kz"},
    "halyk": {"halykbank.kz", "homebank.kz", "halyklife.kz"},
    "homebank": {"homebank.kz", "halykbank.kz"},
    "egov": {"egov.kz", "gov.kz"},
    "jusan": {"jusan.kz", "jusanbank.kz"},
    "forte": {"forte.kz", "fortebank.com"},
    "bcc": {"bcc.kz"},
    "freedom": {"freedombank.kz", "ffin.kz", "freedom24.com"},
    "kazpost": {"post.kz", "kazpost.kz"},
    "beeline": {"beeline.kz"},
    "kcell": {"kcell.kz"},
    "tele2": {"tele2.kz"},
    "olx": {"olx.kz"},
    "wildberries": {"wildberries.kz", "wildberries.ru", "wb.ru"},
    "aues": {"aues.kz"},
    "google": {"google.com", "google.kz", "gmail.com", "youtube.com"},
    "microsoft": {"microsoft.com", "office.com", "outlook.com", "live.com", "microsoftonline.com"},
    "apple": {"apple.com", "icloud.com"},
    "telegram": {"telegram.org", "t.me"},
    "whatsapp": {"whatsapp.com"},
    "paypal": {"paypal.com"},
}

# Human-readable organisation names used in display names / text
BRAND_ALIASES = {
    "kaspi": ["kaspi", "каспи"],
    "halyk": ["halyk", "халык", "homebank"],
    "egov": ["egov", "e-gov", "егов", "электронное правительство", "электрондық үкімет"],
    "jusan": ["jusan", "жусан"],
    "forte": ["forte", "форте"],
    "kazpost": ["kazpost", "казпочта", "қазпошта"],
    "olx": ["olx"],
    "aues": ["aues", "ауэс", "aуэс"],
}

# Brands that are short or ordinary words: match only as a separate token
TOKEN_ONLY_BRANDS = {"bcc", "olx", "apple", "forte", "freedom", "tele2", "aues"}

# Other trusted Kazakhstan domains (universities, government, telecom) that are not
# separate brands but should not be treated as unknown sites.
TRUSTED_KZ = {
    "kaznu.kz", "aues.kz", "enu.kz", "satbayev.university", "kbtu.kz", "sdu.edu.kz", "iitu.edu.kz",
    "nu.edu.kz", "kimep.kz", "narxoz.kz", "almau.edu.kz",
    "gov.kz", "egov.kz", "enbek.kz", "nationalbank.kz", "telecom.kz",
}

OFFICIAL_DOMAINS = set().union(*OFFICIAL_BRANDS.values()) | TRUSTED_KZ

FREE_MAIL = {
    "gmail.com", "mail.ru", "inbox.ru", "list.ru", "bk.ru", "yandex.ru", "yandex.kz", "ya.ru",
    "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com", "proton.me",
    "protonmail.com", "rambler.ru", "gmx.com", "aol.com", "mail.com", "zoho.com",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "cutt.ly", "goo.gl", "t.co", "is.gd", "ow.ly", "clck.ru",
    "rb.gy", "shorturl.at", "v.gd", "tiny.cc", "u.to", "qps.ru",
}

SUSPICIOUS_TLDS = {
    "top", "xyz", "click", "online", "site", "icu", "buzz", "shop", "live", "rest",
    "monster", "cyou", "cfd", "sbs", "quest", "zip", "mov", "win", "loan", "work", "support",
}

# Latin lookalikes for Cyrillic / Greek letters attackers mix into domains
CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "к": "k",
    "м": "m", "т": "t", "н": "h", "в": "b", "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d",
    "ո": "n", "ɡ": "g", "ⅼ": "l", "ο": "o", "α": "a", "ρ": "p", "ε": "e", "ι": "i",
    "0": "o", "1": "l",
})


def decode_host(host: str) -> str:
    """Return the unicode form of a host (xn-- punycode decoded)."""
    host = (host or "").strip().strip(".").lower()
    if "xn--" not in host:
        return host
    try:
        return host.encode("ascii").decode("idna")
    except (UnicodeError, ValueError):
        return host


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address((host or "").strip("[]"))
        return True
    except ValueError:
        return False


def registered_domain(host: str) -> str:
    host = decode_host(host)
    if not host or is_ip(host):
        return host
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in MULTI_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def domain_label(domain: str) -> str:
    """'kaspi-help.xyz' -> 'kaspi-help', 'shop.com.kz' -> 'shop'."""
    domain = registered_domain(domain)
    parts = domain.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_PART_SUFFIXES:
        return parts[-3]
    return parts[0] if parts else domain


def tld(host: str) -> str:
    host = decode_host(host)
    return host.rsplit(".", 1)[-1] if "." in host else ""


def is_official(host: str) -> bool:
    host = decode_host(host)
    if registered_domain(host) in OFFICIAL_DOMAINS:
        return True
    return any(host == d or host.endswith("." + d) for d in OFFICIAL_DOMAINS)


def has_non_ascii(host: str) -> bool:
    return any(ord(ch) > 127 for ch in decode_host(host))


def _script(ch: str) -> str | None:
    if not ch.isalpha():
        return None
    if ch.isascii():
        return "latin"
    name = unicodedata.name(ch, "")
    if name.startswith("CYRILLIC"):
        return "cyrillic"
    if name.startswith("GREEK"):
        return "greek"
    if name.startswith("LATIN"):
        return "latin"
    return "other"


def is_mixed_script(host: str) -> bool:
    """True if one label mixes alphabets (e.g. Latin 'kspi' + Cyrillic 'а') —
    the homoglyph trick. A fully Cyrillic domain like 'ауарайы.com' is not mixed."""
    for label in decode_host(host).split("."):
        scripts = {s for s in (_script(ch) for ch in label) if s}
        if len(scripts) > 1:
            return True
    return False


def skeleton(text: str) -> str:
    """Map confusable characters to Latin so 'kаspi' (Cyrillic а) == 'kaspi'."""
    text = unicodedata.normalize("NFKC", text.lower())
    return text.translate(CONFUSABLES)


def impersonated_brand(host: str) -> tuple[str, str] | None:
    """If host pretends to be a known brand but is not its official domain,
    return (brand, how). Otherwise None."""
    host = decode_host(host)
    if not host or is_ip(host):
        return None
    reg = registered_domain(host)
    if is_official(host) or reg in FREE_MAIL or reg in SHORTENERS:
        return None

    label = domain_label(reg)
    full_skel = skeleton(host)
    label_skel = skeleton(label)

    sub = full_skel[: -len(reg)] if full_skel.endswith(reg) else ""
    for brand, officials in OFFICIAL_BRANDS.items():
        if brand in TOKEN_ONLY_BRANDS:
            if any(sub and o in sub for o in officials):
                return brand, f"адрес начинается с официального домена {brand}, но настоящий домен — {reg}"
            # short / common-word brands only match as a whole token to avoid noise
            tokens = set(label_skel.replace("-", ".").split("."))
            if brand in tokens:
                return brand, f"название бренда «{brand}» в чужом домене {reg}"
            continue

        if brand in label_skel:
            if label != label_skel:
                return brand, f"домен {reg} подделывает «{brand}» символами другого алфавита"
            return brand, f"название бренда «{brand}» в чужом домене {reg}"

        if brand in sub:
            return brand, f"«{brand}» спрятан в поддомене, настоящий домен — {reg}"

        for official in officials:
            if sub and official in sub:
                return brand, f"адрес начинается с «{official}», но настоящий домен — {reg}"
            off_label = domain_label(official)
            if len(off_label) >= 5 and 0 < levenshtein(label_skel, off_label) <= 1:
                return brand, f"домен {reg} отличается от официального {official} на одну букву"
    return None


def mentioned_brand(text: str) -> str | None:
    low = skeleton(text or "")
    for brand, aliases in BRAND_ALIASES.items():
        for alias in aliases:
            if skeleton(alias) in low:
                return brand
    for brand in OFFICIAL_BRANDS:
        if len(brand) >= 4 and brand in low:
            return brand
    return None
