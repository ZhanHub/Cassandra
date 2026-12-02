"""Layer 4: attachments — static analysis only, files are NEVER executed.

What we look at:
  * real file type by magic bytes vs. the extension in the name
  * dangerous / executable types, double extensions, RTL-override tricks
  * Office macros (OOXML vbaProject.bin, legacy OLE VBA streams)
  * PDF active content (JavaScript, OpenAction, Launch, embedded files)
  * archives: encrypted entries, dangerous files inside (one level deep), zip bombs
  * HTML attachments with password forms (credential phishing offline pages)
  * EICAR antivirus test string
  * SHA-256 for every file (lookup in threat intel when available)
"""
import hashlib
import io
import re
import zipfile

from . import domains
from .evidence import Evidence, combine
from .message import Attachment, parse_html

EXECUTABLE_EXT = {
    "exe", "scr", "com", "pif", "bat", "cmd", "msi", "msp", "dll", "cpl", "jar", "ps1", "psm1",
    "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "lnk", "reg", "inf", "scf", "url", "chm",
    "appref-ms", "msc", "gadget", "application", "settingcontent-ms",
}
CONTAINER_EXT = {"iso", "img", "vhd", "vhdx", "one", "cab"}
MACRO_EXT = {"docm", "xlsm", "pptm", "dotm", "xltm", "xlam", "ppsm", "potm"}
ARCHIVE_EXT = {"zip", "rar", "7z", "gz", "tar", "tgz", "bz2", "xz", "arj", "ace"}
DOCUMENT_EXT = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "csv"}
HTML_EXT = {"html", "htm", "shtml", "xhtml", "svg"}

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
MAX_RATIO = 200          # uncompressed / compressed — beyond that we call it a zip bomb
MAX_INNER_FILES = 200

MAGIC = [
    (b"MZ", "exe", "исполняемый файл Windows (PE)"),
    (b"\x7fELF", "elf", "исполняемый файл Linux"),
    (b"%PDF", "pdf", "PDF-документ"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole", "документ Office старого формата (OLE)"),
    (b"PK\x03\x04", "zip", "ZIP-контейнер"),
    (b"Rar!\x1a\x07", "rar", "RAR-архив"),
    (b"7z\xbc\xaf\x27\x1c", "7z", "7-Zip-архив"),
    (b"\x1f\x8b", "gz", "GZIP-архив"),
    (b"\x4c\x00\x00\x00\x01\x14\x02\x00", "lnk", "ярлык Windows (LNK)"),
    (b"{\\rtf", "rtf", "RTF-документ"),
    (b"\x89PNG", "png", "изображение PNG"),
    (b"\xff\xd8\xff", "jpg", "изображение JPEG"),
    (b"GIF8", "gif", "изображение GIF"),
]


def sniff(data: bytes) -> tuple[str, str]:
    for magic, kind, label in MAGIC:
        if data.startswith(magic):
            if kind == "zip":
                return _zip_kind(data)
            return kind, label
    head = data[:2048].lstrip().lower()
    if head.startswith(b"<!doctype html") or b"<html" in head or b"<form" in head or b"<script" in head:
        return "html", "HTML-страница"
    if data[:5].lower() in (b"<?xml",) and b"<svg" in data[:4096].lower():
        return "svg", "SVG-изображение (может содержать скрипты)"
    if data.count(b"\x00") == 0 and data[:4096].strip():
        return "text", "текст"
    return "unknown", "неизвестный двоичный формат"


def _zip_kind(data: bytes) -> tuple[str, str]:
    try:
        names = zipfile.ZipFile(io.BytesIO(data)).namelist()
    except (zipfile.BadZipFile, ValueError):
        return "zip", "ZIP-контейнер (повреждён)"
    if "[Content_Types].xml" in names:
        if any(n.startswith("word/") for n in names):
            return "docx", "документ Word (OOXML)"
        if any(n.startswith("xl/") for n in names):
            return "xlsx", "таблица Excel (OOXML)"
        if any(n.startswith("ppt/") for n in names):
            return "pptx", "презентация PowerPoint (OOXML)"
        return "ooxml", "документ Office (OOXML)"
    if "META-INF/MANIFEST.MF" in names:
        return "jar", "Java-архив (JAR)"
    return "zip", "ZIP-архив"


def _ext(name: str) -> str:
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def _ooxml_has_macros(data: bytes) -> bool:
    try:
        names = zipfile.ZipFile(io.BytesIO(data)).namelist()
    except (zipfile.BadZipFile, ValueError):
        return False
    return any(n.lower().endswith("vbaproject.bin") for n in names)


def _ole_has_macros(data: bytes) -> bool:
    return any(marker in data for marker in (b"_VBA_PROJECT", b"V\x00B\x00A\x00", b"Macros", b"VBA"))


PDF_ACTIVE = [
    (rb"/JavaScript", "JavaScript внутри PDF", 45),
    (rb"/JS\b", "JavaScript внутри PDF", 45),
    (rb"/OpenAction", "действие при открытии (OpenAction)", 20),
    (rb"/AA\b", "автоматические действия (AA)", 15),
    (rb"/Launch", "запуск внешней программы (Launch)", 60),
    (rb"/EmbeddedFile", "вложенный файл внутри PDF", 25),
    (rb"/SubmitForm", "отправка формы на сервер", 25),
    (rb"/URI\s*\(", "ссылки внутри PDF", 0),
]


def _analyze_html(name: str, data: bytes, proof: str) -> list[Evidence]:
    out = []
    markup = data.decode("utf-8", "replace")
    parsed = parse_html(markup)
    low = markup.lower()
    if parsed.password_inputs:
        actions = [f["action"] for f in parsed.forms if f["action"]]
        where = ", ".join(actions[:2]) if actions else "скрипт на странице"
        out.append(Evidence("attachments", "HTML-вложение с полем пароля", 70,
                            f"Файл {name} — офлайн-копия страницы входа. Данные уходят: {where}.", proof,
                            tags=["credential_harvest"]))
    if "atob(" in low or "unescape(" in low or "fromcharcode" in low:
        out.append(Evidence("attachments", "Закодированный скрипт в HTML-вложении", 35,
                            "Скрипт расшифровывает содержимое на лету (HTML smuggling).", proof))
    if re.search(r"(window\.)?location(\.href)?\s*=|http-equiv=[\"']?refresh", low):
        out.append(Evidence("attachments", "HTML-вложение перенаправляет на сайт", 20,
                            "При открытии файл сам открывает внешний адрес.", proof))
    brand = domains.mentioned_brand(markup)
    if brand and parsed.password_inputs:
        out.append(Evidence("attachments", f"Поддельная страница входа «{brand}»", 30,
                            "Внутри файла упоминается бренд и есть форма пароля.", proof))
    return out


def _analyze_zip(name: str, data: bytes, proof: str, depth: int) -> tuple[list[Evidence], list[dict]]:
    out, inner = [], []
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
        infos = archive.infolist()
    except (zipfile.BadZipFile, ValueError):
        return [Evidence("attachments", "Повреждённый архив", 10, f"{name} не открывается как ZIP.", proof)], inner

    total = sum(i.file_size for i in infos)
    compressed = sum(i.compress_size for i in infos) or 1
    if len(infos) > MAX_INNER_FILES or total / compressed > MAX_RATIO:
        out.append(Evidence("attachments", "Возможная zip-бомба", 40,
                            f"{len(infos)} файлов, распаковка ×{total // compressed}.", proof))
        return out, inner

    encrypted = [i.filename for i in infos if i.flag_bits & 0x1]
    if encrypted:
        out.append(Evidence("attachments", "Архив защищён паролем", 40,
                            "Содержимое зашифровано — его не может проверить ни антивирус, ни Phantom. "
                            "Так доставляют вирусы мимо почтовых фильтров.",
                            f"{name}: " + ", ".join(encrypted[:5]), tags=["encrypted_archive"]))

    for info in infos:
        if info.is_dir():
            continue
        inner_name = info.filename.rsplit("/", 1)[-1]
        entry = {"filename": f"{name} → {info.filename}", "size": info.file_size, "encrypted": bool(info.flag_bits & 0x1)}
        inner.append(entry)
        ext = _ext(inner_name)
        if ext in EXECUTABLE_EXT or ext in CONTAINER_EXT:
            out.append(Evidence("attachments", "Внутри архива исполняемый файл", 65,
                                f"«{inner_name}» — тип .{ext} запускает код при открытии.",
                                entry["filename"], critical=ext in EXECUTABLE_EXT, tags=["executable"]))
            continue
        if entry["encrypted"] or depth >= 1 or info.file_size > 5 * 1024 * 1024:
            continue
        try:
            content = archive.read(info)
        except (RuntimeError, zipfile.BadZipFile, NotImplementedError, ValueError):
            continue
        sub_ev, _ = analyze_bytes(inner_name, content, depth=depth + 1, proof_prefix=f"{name} → ")
        out.extend(sub_ev)
    return out, inner


def analyze_bytes(name: str, data: bytes, depth: int = 0, proof_prefix: str = "") -> tuple[list[Evidence], dict]:
    out: list[Evidence] = []
    proof = f"{proof_prefix}{name}"
    kind, kind_label = sniff(data)
    ext = _ext(name)
    sha256 = hashlib.sha256(data).hexdigest()
    info = {"filename": name, "size": len(data), "type": kind_label, "kind": kind, "ext": ext, "sha256": sha256,
            "inner": [], "risk": 0}

    if EICAR in data[:4096]:
        out.append(Evidence("attachments", "Тестовая сигнатура антивируса (EICAR)", 95,
                            "Стандартный безопасный тестовый файл: так проверяют, что антивирусная проверка работает.",
                            proof, critical=True, tags=["eicar"]))

    if "‮" in name:
        out.append(Evidence("attachments", "Имя файла перевёрнуто символом RTLO", 60,
                            "Символ Right-to-Left Override прячет настоящее расширение (например, «txt.exe» выглядит как «exe.txt»).",
                            proof, critical=True))

    parts = name.lower().split(".")
    if len(parts) >= 3 and parts[-2] in DOCUMENT_EXT and parts[-1] in EXECUTABLE_EXT:
        out.append(Evidence("attachments", "Двойное расширение", 60,
                            f"Файл выглядит как .{parts[-2]}, но на самом деле .{parts[-1]}.", proof,
                            critical=True, tags=["double_extension"]))

    if kind in ("exe", "elf") or ext in EXECUTABLE_EXT:
        out.append(Evidence("attachments", "Исполняемый файл во вложении", 70,
                            f"{kind_label if kind in ('exe', 'elf') else 'тип .' + ext} — при открытии выполнит код на компьютере.",
                            proof, critical=True, tags=["executable"]))
    elif kind == "lnk":
        out.append(Evidence("attachments", "Ярлык Windows во вложении", 70,
                            "LNK-файл запускает команды при двойном клике.", proof, critical=True))
    elif ext in CONTAINER_EXT:
        out.append(Evidence("attachments", "Образ диска или контейнер во вложении", 45,
                            f".{ext} обходит защиту Windows «Mark of the Web» и часто прячет вирус.", proof))

    # extension says document, content says something else
    expected = {"pdf": {"pdf"}, "docx": {"docx", "ooxml"}, "xlsx": {"xlsx", "ooxml"}, "pptx": {"pptx", "ooxml"},
                "doc": {"ole", "rtf"}, "xls": {"ole"}, "ppt": {"ole"}, "jpg": {"jpg"}, "jpeg": {"jpg"},
                "png": {"png"}, "zip": {"zip", "docx", "xlsx", "pptx", "ooxml", "jar"}}
    if ext in expected and kind not in expected[ext] and kind not in ("unknown", "text"):
        out.append(Evidence("attachments", "Тип файла не совпадает с расширением", 50,
                            f"Имя говорит .{ext}, а внутри {kind_label}.", proof, tags=["type_mismatch"]))

    if ext in MACRO_EXT or (kind in ("docx", "xlsx", "pptx", "ooxml") and _ooxml_has_macros(data)):
        out.append(Evidence("attachments", "Документ Office с макросами", 55,
                            "Макросы могут скачать и запустить вирус после «Включить содержимое».",
                            proof, tags=["macro"]))
    elif kind == "ole" and _ole_has_macros(data):
        out.append(Evidence("attachments", "Документ Office старого формата с макросами", 55,
                            "В файле найден VBA-проект.", proof, tags=["macro"]))

    if kind == "pdf":
        for pattern, label, weight in PDF_ACTIVE:
            if weight and re.search(pattern, data):
                out.append(Evidence("attachments", f"PDF: {label}", weight, "", proof, critical=pattern == rb"/Launch"))

    if kind in ("html", "svg") or ext in HTML_EXT:
        out.extend(_analyze_html(name, data, proof))

    if kind == "jar":
        out.append(Evidence("attachments", "Java-архив во вложении", 60, "JAR запускает Java-код.", proof, critical=True))
    elif kind == "zip" or (ext in ARCHIVE_EXT and kind == "zip"):
        zip_ev, inner = _analyze_zip(name, data, proof, depth)
        out.extend(zip_ev)
        info["inner"] = inner
    elif kind in ("rar", "7z") or ext in ARCHIVE_EXT - {"zip"}:
        out.append(Evidence("attachments", "Архив, который Phantom не распаковывает", 15,
                            f"{kind_label}: содержимое не проверено.", proof))

    info["risk"] = combine(out)[0] if out else 0
    return out, info


def check(attachments: list[Attachment], intel=None) -> tuple[list[dict], list[Evidence]]:
    infos, evidence = [], []
    for att in attachments[:20]:
        items, info = analyze_bytes(att.filename, att.data)
        info["content_type"] = att.content_type
        if intel is not None and hasattr(intel, "lookup_hash"):
            hit = intel.lookup_hash(info["sha256"])
            if hit:
                items.append(Evidence("intel", "Хеш файла найден в базе вредоносов", 95, hit.get("detail", ""),
                                      info["sha256"], critical=True))
        infos.append(info)
        evidence.extend(items)
    return infos, evidence
