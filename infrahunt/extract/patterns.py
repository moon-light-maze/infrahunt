"""Regular expressions shared by the quality gate and candidate extraction."""
from __future__ import annotations

import ipaddress
import re

DEFANG_MARKERS = re.compile(r"hxxps?://|\[\.\]|\(\.\)|\{\.\}|\[dot\]|\[:\]|\[@\]|\[at\]", re.I)
ATTACK_ID = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")
CVE_ID = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
JARM = re.compile(r"\b[0-9a-f]{62}\b", re.I)
JA4 = re.compile(r"\b[tqd]\d{2}[di]\d{4}h?\d?_[0-9a-f]{12}_[0-9a-f]{12}\b", re.I)
JA4S = re.compile(r"\b[tq]\d{2}[di]\d{2}h?\d?_[0-9a-f]{4}_[0-9a-f]{12}\b", re.I)
JA4X = re.compile(r"\b[0-9a-f]{12}_[0-9a-f]{12}_[0-9a-f]{12}\b", re.I)
JA3 = re.compile(r"\b[0-9a-f]{32}\b", re.I)  # md5-shaped; disambiguated by context words
ASN = re.compile(r"\bAS(?:N)?\s?(\d{2,7})\b")
IOC_HEADING = re.compile(
    r"^\s{0,3}(?:#{1,6}\s*)?(?:indicators?\s+of\s+compromise|iocs?\b|indicators\b|infrastructure\b|"
    r"network\s+indicators|detection|hunting|appendix|c2\s+servers?|command[- ]and[- ]control|"
    r"file\s+hashes|domains?\b|ip\s+addresses|urls?\b|yara|sigma)",
    re.I | re.M,
)
MARKETING = re.compile(
    r"\b(webinar|request a demo|free trial|our platform|learn more about our|solution brief|pricing|"
    r"schedule a demo|contact sales|datasheet|press release|award|partnership announcement)\b",
    re.I,
)
MD_HEADING = re.compile(r"^\s{0,3}#{1,6}\s+(.+?)\s*$")

DOC_RANGES = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
]

FILENAME_TLDS = {"exe", "dll", "php", "js", "py", "ps1", "bat", "vbs", "zip", "rar", "doc", "docx", "xls",
                 "xlsx", "pdf", "txt", "log", "dat", "bin", "tmp", "lnk", "jar", "class", "sh", "so", "hta",
                 "iso", "img", "msi", "scr", "cab", "sys", "ini", "cfg", "json", "xml", "yaml", "yml", "html",
                 "htm", "asp", "aspx", "jsp", "conf", "bak", "pem", "key", "crt", "csv", "md", "go", "rs", "c",
                 "cpp", "h", "cs", "ts", "rb", "pl", "elf", "apk", "dmg", "pkg", "deb", "rpm"}


def ip_hint(value: str) -> str | None:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return "invalid_ip"
    for net in DOC_RANGES:
        if ip in net:
            return "rfc5737_documentation_range"
    if ip.is_private:
        return "private_range"
    if ip.is_loopback:
        return "loopback"
    if ip.is_multicast or ip.is_reserved or ip.is_link_local or ip.is_unspecified:
        return "reserved_or_special"
    return None


def looks_like_filename(domain: str) -> bool:
    tld = domain.rsplit(".", 1)[-1].lower()
    return tld in FILENAME_TLDS


_REFANG_RULES = [
    (re.compile(r"\bhxxp(s?)(?=:|\[:\])", re.I), r"http\1"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\\\.", re.I), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[/\]"), "/"),
    (re.compile(r"\[@\]|\[at\]", re.I), "@"),
]


def refang_text(text: str) -> str:
    """Refang a whole report, leaving whitespace untouched.

    iocextract.refang_data() expects a single URL: urlparse strips newlines and tabs, which
    glues indicators on neighbouring lines together ("192.0.2.1\\n192.0.2.2" -> "192.0.2.1192.0.2.2").
    """
    for rx, repl in _REFANG_RULES:
        text = rx.sub(repl, text)
    return text


def defang_tolerant_regex(value: str) -> re.Pattern:
    """Match `value` as it might appear defanged in report text."""
    esc = re.escape(value)
    esc = esc.replace(r"\.", r"(?:\.|\[\.\]|\(\.\)|\{\.\}|\[dot\]|\s\.\s|\sdot\s)")
    esc = esc.replace(r"http", r"h(?:tt|xx)p")
    esc = esc.replace(r"\:", r"(?:\:|\[\:\])")
    esc = esc.replace(r"@", r"(?:@|\[@\]|\[at\])")
    return re.compile(esc, re.I)
