"""Clean Uzbek text so the model and the rules always see the same form.

    normalize("Ассалому алайкум! Кодни юборинг: http://bit.ly/x")
    -> "assalomu alaykum! kodni yuboring: <url>"

What it does:
  1. Makes every apostrophe variant the same: o‘ oʻ o` o’ -> o'
  2. Removes invisible characters (scammers use them to slip past filters)
  3. Converts Uzbek Cyrillic to Latin: Ассалому -> assalomu
  4. Replaces private or changing details with tags: <url>, <email>, <card>,
     <phone>, <username>, <num>. This protects privacy, and the model learns
     "send money to <card>" instead of memorizing exact numbers.
"""
from __future__ import annotations

import re
import unicodedata

# People type the Uzbek apostrophe (o‘, g‘, ma’no) with many different characters.
_APOSTROPHE_RE = re.compile("[`´‘’ʻʼʹ′']")
# Zero-width characters, soft hyphen, byte order mark
_INVISIBLE_RE = re.compile("[­​‌‍⁠﻿]")

# ----------------------------------------------------------- Cyrillic -> Latin
_CYR_TO_LAT = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "ё": "yo", "ж": "j",
    "з": "z", "и": "i", "й": "y", "к": "k", "л": "l", "м": "m", "н": "n",
    "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "у": "u", "ф": "f",
    "х": "x", "ч": "ch", "ш": "sh", "ъ": "'", "ь": "", "э": "e", "ю": "yu",
    "я": "ya", "ў": "o'", "қ": "q", "ғ": "g'", "ҳ": "h",
    # Russian-only letters that sometimes appear inside Uzbek text
    "щ": "sh", "ы": "i",
}
_CYR_VOWELS = set("аеёиоуэюяў")

# ------------------------------------------------------------ private details
_TLDS = sorted(
    "uz com ru net org info io me app pro biz cc tk ml ga cf gq ly gl top xyz click "
    "site online shop store live icu buzz fun club vip link rest cfd sbs".split(),
    key=len, reverse=True,
)
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_URL_RE = re.compile(
    r"(?:https?://|www\.)\S+"                                     # http://..., www....
    r"|\b(?:[a-z0-9-]+\.)+(?:" + "|".join(_TLDS) + r")\b(?:/\S*)?"  # uzum-sovga.top/abc
)
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ -]?){15}\d(?!\d)")          # 8600 1234 5678 9012
_PHONE_RE = re.compile(                                            # +998 90 123 45 67
    r"(?<!\d)(?:\+?998[\s-]?)?\(?\d{2}\)?[\s-]?\d{3}[\s-]?\d{2}[\s-]?\d{2}(?!\d)"
)
_USERNAME_RE = re.compile(r"@[a-z0-9_]{3,}")
_NUMBER_RE = re.compile(r"\d+")
_REPEAT_RE = re.compile(r"(.)\1{2,}")                              # "zzzz" -> "zz"
_SPACES_RE = re.compile(r"\s+")


def _clean(text: str) -> str:
    text = _APOSTROPHE_RE.sub("'", text)        # before NFKC, which would split ´ in two
    text = unicodedata.normalize("NFKC", text)  # fancy or full-width letters -> normal ones
    text = _INVISIBLE_RE.sub("", text)
    return text.lower()


def normalize(text: str) -> str:
    """Return the cleaned text that the model and the red-flag rules work on."""
    text = _clean(text)
    text = _EMAIL_RE.sub(" <email> ", text)
    text = _URL_RE.sub(" <url> ", text)
    text = _CARD_RE.sub(" <card> ", text)
    text = _PHONE_RE.sub(" <phone> ", text)
    text = _USERNAME_RE.sub(" <username> ", text)
    text = cyrillic_to_latin(text)
    text = _NUMBER_RE.sub(" <num> ", text)
    text = _REPEAT_RE.sub(r"\1\1", text)
    return _SPACES_RE.sub(" ", text).strip()


def find_urls(text: str) -> list[str]:
    """All links in the message (lowercase), for the link checks in red_flags.py."""
    text = _EMAIL_RE.sub(" ", _clean(text))
    return [m.group(0).rstrip(".,;:!?)»\"'") for m in _URL_RE.finditer(text)]


def cyrillic_to_latin(text: str) -> str:
    """Convert lowercase Uzbek Cyrillic to Latin. Latin text passes through unchanged."""
    result = []
    prev = ""
    for ch in text:
        if ch == "е":
            # "ye" at the start of a word or after a vowel: ер -> yer, поезд -> poyezd
            starts_word = not prev.isalpha()
            result.append("ye" if starts_word or prev in _CYR_VOWELS or prev in "ъь" else "e")
        elif ch == "ц":
            # "ts" after a vowel (милиция -> militsiya), otherwise "s" (цирк -> sirk)
            result.append("ts" if prev in _CYR_VOWELS else "s")
        else:
            result.append(_CYR_TO_LAT.get(ch, ch))
        prev = ch
    return "".join(result)


# -------------------------------------------------------------- language check
# A rough check, only used to politely refuse Russian and English messages.
_UZ_WORDS = {
    "va", "bu", "shu", "men", "sen", "siz", "biz", "ular", "bilan", "uchun", "emas",
    "bor", "yo'q", "yoq", "ham", "xam", "edi", "kerak", "nima", "nega", "qanday",
    "qachon", "iltimos", "rahmat", "raxmat", "salom", "assalomu", "alaykum", "yaxshi",
    "bo'ladi", "boladi", "mumkin", "endi", "hozir", "xozir", "bugun", "ertaga", "kecha",
    "sizga", "sizni", "menga", "meni", "mening", "xabar", "havola", "kodni",
    "kartangiz", "pul", "pulni", "so'm", "ming", "yuboring", "qiling", "faqat", "yoki",
    "lekin", "agar", "juda", "tabriklaymiz", "hurmatli", "xurmatli", "mijoz", "aka",
    "opa", "uka", "onajon", "xo'p", "mana", "keyin", "yangi", "raqam", "ovoz", "bering",
}
_UZ_SUFFIXES = (
    "ning", "ngiz", "imiz", "larni", "larga", "lari", "dagi", "dan", "ga", "ni", "da",
    "yapti", "yapman", "yapsiz", "moqda", "dingiz", "sizmi", "laymiz", "landi", "lanadi",
    "ib", "gan", "maydi",
)
_RU_WORDS = {
    "и", "в", "с", "к", "не", "на", "я", "что", "это", "вы", "вас", "вам", "ваш", "ваша",
    "вашу", "ваши", "для", "по", "как", "мы", "он", "она", "они", "но", "да", "нет",
    "есть", "все", "всё", "если", "или", "уже", "только", "когда", "сейчас", "сегодня",
    "завтра", "можно", "нужно", "очень", "мне", "меня", "тебе", "его", "их", "наш",
    "был", "была", "будет", "может", "за", "же", "бы", "ли", "ещё", "еще", "тоже",
    "здравствуйте", "привет", "спасибо", "пожалуйста", "срочно", "деньги", "ссылке",
    "ссылку", "поздравляем", "выиграли", "получите", "перейдите", "отправьте",
    "введите", "подтвердите", "заблокирована", "заблокирован",
}
_RU_SUFFIXES = ("ть", "ться", "ого", "его", "ая", "ые", "ых", "ую", "ешь", "ите", "ьте")
_EN_WORDS = {
    "the", "and", "is", "are", "you", "your", "to", "of", "for", "in", "with", "this",
    "that", "please", "account", "free", "won", "win", "here", "now", "we", "our",
    "have", "has", "been", "be", "will", "can", "not", "from", "at", "by", "an", "or",
    "if", "my", "me", "do", "get", "dear", "customer", "verify", "card", "code",
    "password", "prize", "send", "hello", "hi", "thanks", "thank", "good",
    "congratulations", "money",
}


def _points(words: list[str], known: set[str], suffixes: tuple[str, ...]) -> int:
    points = 0
    for word in words:
        if word in known:
            points += 2
        elif any(word.endswith(s) and len(word) > len(s) + 2 for s in suffixes):
            points += 1
    return points


def detect_language(text: str) -> str:
    """Guess the language: 'uz', 'ru', 'en' or 'unknown'.

    When unsure it says 'unknown', and the message is still checked.
    """
    text = _clean(text)
    text = _USERNAME_RE.sub(" ", _URL_RE.sub(" ", _EMAIL_RE.sub(" ", text)))
    cyrillic = len(re.findall(r"[а-яёўқғҳ]", text))
    latin = len(re.findall(r"[a-z]", text))
    if cyrillic == 0 and latin == 0:
        return "unknown"

    if cyrillic >= latin:
        other_lang = "ru"
        other = _points(re.findall(r"[а-яёўқғҳ]+", text), _RU_WORDS, _RU_SUFFIXES)
        other += 2 * len(re.findall(r"[ыщ]", text))       # letters Uzbek does not use
        latin_words = re.findall(r"[a-z']+", cyrillic_to_latin(text))
        uzbek = _points(latin_words, _UZ_WORDS, _UZ_SUFFIXES)
        uzbek += 2 * len(re.findall(r"[ўқғҳ]", text))     # letters Russian does not use
    else:
        words = re.findall(r"[a-z']+", text)
        other_lang = "en"
        other = _points(words, _EN_WORDS, ())
        uzbek = _points(words, _UZ_WORDS, _UZ_SUFFIXES)

    if other > uzbek:
        return other_lang
    return "uz" if uzbek > 0 else "unknown"
