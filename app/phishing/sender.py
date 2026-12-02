"""Layer 1: sender and headers."""
from . import domains
from .evidence import Evidence
from .message import Message


def check(msg: Message) -> list[Evidence]:
    out: list[Evidence] = []
    addr, name, from_domain = msg.from_addr, msg.from_name, msg.from_domain
    shown = f"{name} <{addr}>" if name else addr

    if not addr:
        if msg.source == "form" and name:
            brand = domains.mentioned_brand(name)
            if brand:
                out.append(Evidence("sender", "Отправитель назван организацией, но адрес не указан", 10,
                                    "Без адреса нельзя проверить, что письмо действительно от неё.", name))
        return out

    official = domains.is_official(from_domain) and domains.registered_domain(from_domain) not in domains.FREE_MAIL
    reg = domains.registered_domain(from_domain)

    # display name says "Kaspi Bank" but the address is elsewhere
    brand_in_name = domains.mentioned_brand(name)
    if brand_in_name and not official:
        officials = ", ".join(sorted(domains.OFFICIAL_BRANDS.get(brand_in_name, [])))
        out.append(Evidence(
            "sender", "Имя отправителя не совпадает с адресом", 45,
            f"Письмо подписано как «{name}», но отправлено с {reg}. Официальные домены: {officials or '—'}.",
            shown, tags=["spoofing"]))

    imp = domains.impersonated_brand(from_domain)
    if imp:
        out.append(Evidence("sender", "Домен отправителя — двойник известной организации", 50,
                            imp[1], shown, tags=["lookalike"]))

    if domains.is_mixed_script(from_domain):
        out.append(Evidence("sender", "В адресе отправителя смешаны алфавиты", 40,
                            f"Домен в настоящем виде: {domains.decode_host(from_domain)}", shown))

    if reg in domains.FREE_MAIL and (brand_in_name or domains.mentioned_brand(msg.subject)):
        out.append(Evidence("sender", "Организация пишет с бесплатной почты", 30,
                            f"Банки и госорганы не отправляют письма с {reg}.", shown))

    if domains.tld(from_domain) in domains.SUSPICIOUS_TLDS and not official:
        out.append(Evidence("sender", "Домен отправителя в зоне, популярной у мошенников", 15,
                            f"Зона .{domains.tld(from_domain)}", shown))

    if msg.reply_to and domains.registered_domain(msg.reply_to.rsplit("@", 1)[-1]) != reg:
        out.append(Evidence("sender", "Ответ уйдёт на другой адрес (Reply-To)", 25,
                            f"Письмо от {addr}, но ответ попадёт на {msg.reply_to}.",
                            f"Reply-To: {msg.reply_to}"))

    if msg.return_path and "@" in msg.return_path and msg.auth_results.get("dmarc") != "pass":
        rp_reg = domains.registered_domain(msg.return_path.rsplit("@", 1)[-1])
        if rp_reg != reg:
            out.append(Evidence("sender", "Адрес возврата (Return-Path) с другого домена", 10,
                                f"Отправитель {reg}, реальный отправитель конверта {rp_reg}.",
                                f"Return-Path: {msg.return_path}"))

    auth = msg.auth_results
    for key in ("spf", "dkim", "dmarc"):
        value = auth.get(key)
        if value in ("fail", "softfail", "permerror"):
            weight = 35 if key == "dmarc" else 20
            out.append(Evidence("sender", f"Проверка {key.upper()} не пройдена", weight,
                                "Почтовый сервер получателя не подтвердил, что письмо пришло от этого домена.",
                                f"{key}={value}"))

    if official and auth.get("dmarc") == "pass":
        out.append(Evidence("sender", "Официальный домен, DMARC пройден", -50,
                            f"Письмо подтверждено доменом {reg}.", f"dmarc=pass ({reg})"))
    elif official and auth.get("dkim") == "pass" and auth.get("spf") == "pass":
        out.append(Evidence("sender", "Официальный домен, SPF и DKIM пройдены", -40,
                            f"Письмо подтверждено доменом {reg}.", "spf=pass, dkim=pass"))
    elif auth.get("spf") == "pass" and not official and (brand_in_name or imp):
        out.append(Evidence("sender", "SPF пройден, но для чужого домена", 0,
                            "SPF лишь подтверждает, что письмо пришло с сервера этого домена. "
                            "Мошенник настраивает SPF для своего домена-двойника.", "spf=pass"))
    return out
