"""Layer 3: the words of the letter (ru / kk / en).

Each category is a social-engineering lever. A hit stores the exact fragment
so the console can show the proof.
"""
import re

from . import domains
from .evidence import Evidence

CATEGORIES = [
    {
        "key": "urgency",
        "title": "Давление срочностью",
        "weight": 15,
        "detail": "Мошенники торопят, чтобы человек не успел подумать.",
        "patterns": [
            r"срочно", r"немедленно", r"в течение \d+\s*(час|мин|сут|дн)", r"сегодня до", r"последн\w* (день|шанс|предупрежд)",
            r"шұғыл", r"дереу", r"тез арада", r"\d+\s*сағат ішінде",
            r"urgent", r"immediately", r"within \d+ hours", r"act now", r"final notice",
        ],
    },
    {
        "key": "threat",
        "title": "Угроза блокировкой или штрафом",
        "weight": 20,
        "detail": "Страх потерять деньги или доступ — главный рычаг фишинга.",
        "patterns": [
            r"заблокир\w+", r"блокировк\w+", r"приостановл\w+", r"штраф\w*", r"задолженност\w+", r"арест\w*",
            r"подозрительн\w+ (операц|вход|активн)", r"несанкционирован\w+", r"взлом\w*", r"мошенническ\w+ операц",
            r"бұғатта\w+", r"айыппұл\w*", r"қарыз\w*",
            r"suspended", r"locked", r"unusual (sign-in|activity)", r"blocked",
        ],
    },
    {
        "key": "secrets",
        "title": "Просят код, пароль или данные карты",
        "weight": 45,
        "detail": "Ни банк, ни госорган никогда не просят SMS-код, CVV или пароль.",
        "patterns": [
            r"код\w* из (смс|sms)", r"(смс|sms)[- ]код\w*", r"одноразов\w+ (код|пароль)", r"cvv", r"cvc", r"пин[- ]?код\w*",
            r"срок действия карты", r"номер (вашей )?карты", r"данные (вашей )?карты", r"(назовите|сообщите|продиктуйте|введите) (код|пароль)",
            r"(смс|sms)[- ]?кодты", r"кодты (айтыңыз|жіберіңіз|енгізіңіз)", r"құпия ?сөз\w* (айт|жібер|енгіз|көрсет)\w*", r"карта (нөмір|деректер)\w*",
            r"трёхзначный код", r"цифры из (смс|sms|сообщения)", r"данные карты", r"cvv ?код\w*",
            r"verification code", r"one-time (code|password)", r"card number", r"security code",
        ],
    },
    {
        "key": "money",
        "title": "Обещание денег или выигрыша",
        "weight": 20,
        "detail": "Неожиданные бонусы, выплаты и призы — типичная приманка.",
        "patterns": [
            r"выигр\w+", r"приз\w*", r"бонус\w*", r"компенсац\w+", r"выплат\w+", r"возврат средств", r"кэшбэк\w*",
            r"подар(ок|ки|ков|кам|ками)\b", r"розыгрыш\w*", r"стипенди\w+", r"социальн\w+ выплат\w*",
            r"ұтыс\w*", r"сыйлық\w*", r"жүлде\w*", r"өтемақы\w*",
            r"you (have )?won", r"prize", r"refund", r"lottery", r"gift card",
        ],
    },
    {
        "key": "action",
        "title": "Призыв перейти по ссылке или открыть файл",
        "weight": 10,
        "detail": "Письмо подталкивает к действию прямо сейчас.",
        "patterns": [
            r"перейдите по ссылке", r"нажмите (на )?(ссылку|кнопку)", r"пройдите (по ссылке|верификац|авторизац)",
            r"подтвердите (свои |ваши )?(данные|личность|аккаунт|учётн|учетн)", r"откройте (вложен|файл|документ)",
            r"включите (содержимое|макрос|редактирование)", r"обновите (данные|информацию)",
            r"сілтеме\w* (арқылы|бойынша) өт\w*", r"растаңыз",
            r"click (here|the link|below)", r"verify your", r"enable (content|macros|editing)", r"open the attach",
        ],
    },
    {
        "key": "call",
        "title": "Просят позвонить или написать в мессенджер",
        "weight": 20,
        "detail": "Схема «служба безопасности банка»: человека уводят в звонок, где выманивают код.",
        "patterns": [
            r"служб\w+ безопасности", r"позвоните (по номеру|нам|на номер)", r"перезвоните", r"свяжитесь с (нами|оператором)",
            r"напишите (нам )?в (whatsapp|telegram|ватсап|телеграм)", r"қауіпсіздік қызмет\w*", r"хабарласыңыз", r"қоңырау шал\w*",
            r"call (us|this number)", r"call (our|the) (security|fraud) (team|department)",
        ],
    },
    {
        "key": "safe_account",
        "title": "«Безопасный счёт» или кредит на ваше имя",
        "weight": 40,
        "detail": "Классика звонков «из банка/полиции»: безопасных счетов не существует.",
        "patterns": [
            r"безопасн\w+ счёт", r"безопасн\w+ счет", r"защищ[её]нн\w+ счёт", r"резервн\w+ счёт",
            r"(оформ|офор)\w+ (кредит|займ)\w* на ваше имя", r"на ваше имя (пытаются )?оформ\w+",
            r"не кладите трубку", r"қауіпсіз шот\w*", r"қорғалған шот\w*", r"атыңызға несие",
            r"safe account",
        ],
    },
    {
        "key": "easy_money",
        "title": "Лёгкий заработок или «инвестиции»",
        "weight": 20,
        "detail": "Обещания дохода без опыта и высоких процентов — признак мошенничества.",
        "patterns": [
            r"доход от \d", r"доход \d+ ?%", r"\d+ ?% в месяц", r"работа (на дому|онлайн)", r"без опыта",
            r"гарантированн\w+ доход", r"пассивн\w+ доход", r"үйден жұмыс", r"тәжірибесіз", r"ай сайын \d+ ?%",
            r"easy money", r"work from home",
        ],
    },
    {
        "key": "archive_password",
        "title": "Пароль от архива прямо в письме",
        "weight": 30,
        "detail": "Архив с паролем не может проверить антивирус — этим пользуются для доставки вирусов.",
        "patterns": [r"пароль (от|к|для) (архив|файл|документ)\w*", r"архив\w* құпия ?сөз\w*", r"password (for|to) (the )?(archive|zip|file)"],
    },
]

PHONE_RE = re.compile(r"(?:\+7|8)[\s(-]*7\d{2}[\s)-]*\d{3}[\s-]*\d{2}[\s-]*\d{2}")
CARD_RE = re.compile(r"\b(?:\d{4}[ -]?){3}\d{4}\b")

COMPILED = [(c, [re.compile(p, re.IGNORECASE) for p in c["patterns"]]) for c in CATEGORIES]


def _snippet(text: str, start: int, end: int, pad: int = 45) -> str:
    a, b = max(0, start - pad), min(len(text), end + pad)
    frag = " ".join(text[a:b].split())
    return ("…" if a else "") + frag + ("…" if b < len(text) else "")


def check(text: str, from_official: bool = False) -> tuple[list[Evidence], dict]:
    text = text or ""
    found: dict[str, list[str]] = {}
    out: list[Evidence] = []

    for cat, patterns in COMPILED:
        hits = []
        for pattern in patterns:
            match = pattern.search(text)
            if match:
                hits.append(match)
        if not hits:
            continue
        found[cat["key"]] = [m.group(0) for m in hits]
        first = min(hits, key=lambda m: m.start())
        weight = cat["weight"]
        if from_official and cat["key"] in ("urgency", "money", "action"):
            weight = weight // 2
        out.append(Evidence("text", cat["title"], weight,
                            cat["detail"] + " Найдено: " + ", ".join(sorted({m.group(0).lower() for m in hits})[:5]),
                            _snippet(text, first.start(), first.end())))

    phones = PHONE_RE.findall(text)
    if phones:
        found["phones"] = phones
        weight = 15 if ("secrets" in found or "threat" in found or "call" in found) else 5
        out.append(Evidence("text", "В письме номер телефона для связи", weight,
                            "Проверяйте номер только на официальном сайте организации.", ", ".join(phones[:3])))

    if CARD_RE.search(text):
        out.append(Evidence("text", "В тексте номер банковской карты", 10, "", CARD_RE.search(text).group(0)))

    brand = domains.mentioned_brand(text)
    if brand:
        found["brand"] = [brand]

    # combo: brand + threat + secrets is the classic Kazakh "Kaspi security" scam
    if brand and "secrets" in found and ("threat" in found or "call" in found):
        out.append(Evidence("text", "Классическая схема «служба безопасности банка»", 30,
                            f"Упоминается {brand}, угроза и просьба сообщить код — вместе это почти всегда мошенничество.",
                            ""))
    return out, found
