"""Red flags: simple rules that explain WHY a message looks like a scam.

The ML model only gives a number. These rules give the user reasons, in Uzbek.
They run on normalized text (see normalize.py): lowercase Latin, apostrophes
as ', and links replaced with <url>.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass(frozen=True)
class RedFlag:
    code: str
    strong: bool   # True: a dangerous request (code, card data, prepayment...)
                   # False: a pressure trick (prize, "only today", threats...)
    reason: str    # shown to the user


# "send / tell / enter / write / give / confirm"
_VERBS = r"(?:yubor|ayt|kirit|tashla|jo'nat|yoz|ber|tasdiqla)"
# The request form of those verbs, not the negative one (-ma: "bermang" = "don't give")
_ASK = rf"{_VERBS}(?!ma)\w*"
# Up to 5 other words in between, inside one sentence, never jumping over a "don't ..." verb
_GAP = rf"(?:(?!{_VERBS}ma)[^\s.!?]+\s+){{0,5}}?"
_PAY = r"(?:to'lov\w*|to'la(?!ma)\w*)"
_NEW_NUMBER = (
    r"(?:yangi\s+raqam|raqamim\s+(?:\S+\s+)?o'zgar|do'stimning\s+raqam|boshqa\s+raqamdan"
    r"|telefonim\s+(?:\S+\s+)?(?:buzil|yo'qol|o'g'irla|ishlamay))"
)
_MONEY = r"(?:\b(?:pul\w*|qarz\w*|tashla\w*|o'tkaz\w*|so'm\w*|kartaga|mln|ming)\b|<card>)"

# (code, strong, patterns, reason). A rule fires when ANY of its patterns matches.
_TEXT_RULES = [
    ("sms_code", True,
     [rf"\b(?:sms|kod\w*|parol\w*),?\s+{_GAP}{_ASK}"],
     "SMS kod yoki parol so'ralmoqda. Kodni hech kimga bermang: bank xodimlari ham "
     "uni hech qachon so'ramaydi."),
    ("card_details", True,
     [rf"\b(?:amal\s+qilish\s+muddat\w*|cvv\w*|cvc\w*|(?:karta|plastik)\w*\s+(?:ma'lumot|rekvizit)\w*)"
      rf",?\s+{_GAP}{_ASK}"],
     "Karta ma'lumotlari (amal qilish muddati, CVV yoki kod) so'ralmoqda. Pul qabul "
     "qilish uchun faqat karta raqami yetarli."),
    ("upfront_payment", True,
     [rf"\boldindan\s+(?:\S+\s+){{0,4}}?(?:{_PAY}|pul\w*\s+(?:tashla|o'tkaz|yubor|to'la)(?!ma)\w*)",
      r"\bavans\w*\s+(?:<num>|to'la)",
      rf"\b(?:komissiya|sug'urta|ro'yxatdan\s+o'tish|hujjat\w*|rasmiylashtirish|yetkazib\s+berish"
      rf"|depozit|bojxona|xizmat\s+haqi\w*)\s+{_GAP}{_PAY}"],
     "Oldindan pul to'lash so'ralmoqda (ish, kredit, yutuq yoki yetkazib berish uchun). "
     "Bu eng ko'p uchraydigan firibgarlik usuli."),
    ("vote_link", True,
     [r"\bovoz\s+(?:\S+\s+){0,2}?ber(?!ma)\w*.*(?:<url>|tanlov|konkurs|musobaqa)",
      r"(?:<url>|tanlov|konkurs|musobaqa).*\bovoz\s+(?:\S+\s+){0,2}?ber(?!ma)\w*"],
     "'Ovoz bering' degan havolalar ko'pincha Telegram akkauntini o'g'irlash uchun "
     "ishlatiladi. Havolani ochmang, raqam va kod kiritmang."),
    ("impersonation", True,
     [rf"{_NEW_NUMBER}.*{_MONEY}", rf"{_MONEY}.*{_NEW_NUMBER}"],
     "Tanish odam nomidan pul so'ralmoqda. Pul yuborishdan oldin o'sha odamning eski "
     "raqamiga o'zingiz qo'ng'iroq qilib tekshiring."),
    ("prize", False,
     [r"\byutib\s+ol\w*", r"\byutdingiz\b", r"\byutuq\w*", r"\bg'olib\w*", r"\bsovrin\w*"],
     "Kutilmagan yutuq yoki sovg'a va'da qilinmoqda. Siz qatnashmagan o'yinda yutib bo'lmaydi."),
    ("urgency", False,
     [r"\b(?:zudlik\s+bilan|shoshiling|darhol|hoziroq|bugunoq|faqat\s+bugun"
      r"|oxirgi\s+imkoniyat|joylar\s+soni\s+cheklangan)\b",
      r"<num>\s+soat\s+ichida"],
     "Shoshiltirmoqda. Firibgarlar o'ylab ko'rishga vaqt bermaslik uchun shunday qiladi."),
    ("account_threat", False,
     [r"\b(?:karta|hisob|akkaunt|profil|raqam)\w*\s+(?:\S+\s+){0,3}?"
      r"(?:blok\w*|to'xtatil\w*|muzlatil\w*|o'chiril\w*|yopil\w*)",
      r"\bjarima\w*\s+(?:\S+\s+){0,6}?(?:sud\w*|to'la\w*)"],
     "Karta, akkaunt yoki raqam bloklanishi bilan qo'rqitmoqda. Bunday xabar kelsa, "
     "bank yoki operatorning rasmiy raqamiga o'zingiz qo'ng'iroq qiling."),
    ("easy_money", False,
     [r"\bkuniga\s+(?:\S+\s+){0,4}?(?:daromad|foyda|ishlab)\w*",
      r"\b(?:kafolatlangan|passiv)\s+(?:daromad|foyda)\w*",
      r"\bfoyda\w*\s+kafolat\w*",
      r"<num>\s*%\s+(?:foyda|daromad)\w*",
      r"\b(?:uydan\s+chiqmasdan|oson\s+pul|tez\s+pul)\b"],
     "Oson va katta daromad va'da qilinmoqda. Kafolatlangan yuqori foyda firibgarlik belgisi."),
]
_COMPILED = [
    (RedFlag(code, strong, reason), [re.compile(p) for p in patterns])
    for code, strong, patterns, reason in _TEXT_RULES
]

# ------------------------------------------------------------------ link checks
_OFFICIAL_DOMAINS = ("click.uz", "payme.uz", "uzum.uz", "paynet.uz", "humocard.uz",
                     "uzcard.uz", "olx.uz", "gov.uz", "pochta.uz")
_BRANDS = ("click", "payme", "uzum", "paynet", "humo", "uzcard", "olx", "gov", "davlat", "pochta")
_SHORTENERS = ("bit.ly", "tinyurl.com", "cutt.ly", "clck.ru", "goo.su", "is.gd", "t.ly",
               "rb.gy", "shorturl.at", "goo.gl")
_RISKY_TLDS = ("top", "xyz", "click", "site", "online", "shop", "store", "live", "icu", "buzz",
               "fun", "club", "vip", "link", "rest", "cfd", "sbs", "tk", "ml", "ga", "cf", "gq")

_FAKE_SITE = RedFlag(
    "fake_site", True,
    "Havola rasmiy saytga (Click, Payme, OLX, davlat saytlari...) o'xshatib yasalgan, lekin "
    "rasmiy emas. Unga karta ma'lumotlarini kiritmang.")
_SHORT_LINK = RedFlag(
    "short_link", False, "Qisqartirilgan havola: asl manzil yashirilgan.")
_RISKY_DOMAIN = RedFlag(
    "risky_domain", False,
    "Havola arzon va ishonchsiz domenda (.top, .xyz, .site kabi). Firibgarlar ko'pincha "
    "shunday saytlardan foydalanadi.")


def link_host(url: str) -> str:
    """The website part of a link: "http://www.uzum-sovga.top/abc" -> "uzum-sovga.top"."""
    if "://" not in url:
        url = "http://" + url
    try:
        return (urlsplit(url).hostname or "").removeprefix("www.")
    except ValueError:
        return ""


def _link_flags(urls: list[str]) -> list[RedFlag]:
    flags = []
    for url in urls:
        host = link_host(url)
        if "." not in host:
            continue
        name, tld = host.rsplit(".", 1)
        official = any(host == d or host.endswith("." + d) for d in _OFFICIAL_DOMAINS)
        if not official and any(brand in name for brand in _BRANDS):
            flags.append(_FAKE_SITE)
        if host in _SHORTENERS:
            flags.append(_SHORT_LINK)
        if tld in _RISKY_TLDS:
            flags.append(_RISKY_DOMAIN)
    return flags


def find_red_flags(clean_text: str, urls: list[str]) -> list[RedFlag]:
    """Red flags in a message. `clean_text` must come from normalize()."""
    flags = [flag for flag, patterns in _COMPILED if any(p.search(clean_text) for p in patterns)]
    for flag in _link_flags(urls):
        if flag not in flags:
            flags.append(flag)
    return flags
