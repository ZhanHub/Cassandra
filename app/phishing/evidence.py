"""Evidence items and the 0-100 score.

Every check returns Evidence objects. The score combines them with a
"noisy-OR": each piece of evidence independently closes part of the remaining
gap to 100, so many weak signals add up, one strong signal is enough, and the
score never exceeds 100. Trust signals (official sender with DMARC pass) shrink
the score. Critical malware evidence forces the "malware" verdict.
"""
from dataclasses import asdict, dataclass, field

LAYERS = {
    "sender": "Отправитель и заголовки",
    "links": "Ссылки",
    "text": "Текст письма",
    "attachments": "Вложения",
    "intel": "Разведка угроз",
    "ml": "ML-модель",
}

VERDICTS = {
    "safe": {"label": "Безопасно", "css": "low"},
    "suspicious": {"label": "Подозрительно", "css": "med"},
    "phishing": {"label": "Фишинг", "css": "high"},
    "malware": {"label": "Вредонос", "css": "high"},
}

SUSPICIOUS_FROM = 25
PHISHING_FROM = 60


@dataclass
class Evidence:
    layer: str
    title: str
    weight: int  # 0..100, negative = trust signal
    detail: str = ""
    proof: str = ""
    critical: bool = False
    tags: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        data = asdict(self)
        data["layer_name"] = LAYERS.get(self.layer, self.layer)
        return data


def combine(evidence: list[Evidence]) -> tuple[int, str]:
    remaining = 1.0
    trust = 1.0
    for item in evidence:
        if item.weight > 0:
            remaining *= 1 - min(item.weight, 95) / 100
        elif item.weight < 0:
            trust *= 1 - min(-item.weight, 90) / 100
    score = round(100 * (1 - remaining) * trust)

    if any(item.critical for item in evidence):
        return max(score, 90), "malware"
    if score >= PHISHING_FROM:
        return score, "phishing"
    if score >= SUSPICIOUS_FROM:
        return score, "suspicious"
    return score, "safe"
