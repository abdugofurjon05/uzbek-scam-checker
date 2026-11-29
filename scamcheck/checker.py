"""Combine the ML model and the red-flag rules into one verdict for the user."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import joblib

from .normalize import detect_language, find_urls, normalize
from .red_flags import RedFlag, find_red_flags

MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "baseline.joblib"

# Each red flag pushes the model's score towards 1.0:  score += (1 - score) * weight
STRONG_WEIGHT = 0.5   # dangerous requests: SMS code, card data, prepayment...
WEAK_WEIGHT = 0.2     # pressure tricks: prizes, "only today", threats...
HIGH_RISK = 0.7       # score >= 0.7 -> red
SUSPICIOUS = 0.4      # score >= 0.4, or any strong flag -> yellow

_HEADLINES = {
    "high": "🔴 XAVF YUQORI: bu firibgarlik bo'lishi ehtimoli katta",
    "suspicious": "🟡 SHUBHALI: ehtiyot bo'ling",
    "low": "🟢 Aniq firibgarlik belgilari topilmadi",
}
_ADVICE = {
    "high": "Javob bermang, havolani ochmang, kod va pul yubormang. Agar tanishingiz nomidan "
            "yozilgan bo'lsa, unga o'zingiz qo'ng'iroq qilib tekshiring.",
    "suspicious": "Ishonch hosil qilmaguningizcha hech narsa qilmang: havolani ochmang, kod, "
                  "karta ma'lumoti yoki pul yubormang.",
    "low": "Baribir esda tuting: SMS kod va karta ma'lumotlarini hech kimga bermang.",
}
_NOT_UZBEK = "Hozircha faqat o'zbek tilidagi xabarlarni tekshira olaman (lotin yoki kirill yozuvida)."


@dataclass
class Verdict:
    level: str                     # "high", "suspicious", "low" or "not_uzbek"
    score: float = 0.0             # final risk, 0..1
    model_score: float = 0.0       # what the ML model alone said
    flags: list[RedFlag] = field(default_factory=list)

    def to_text(self) -> str:
        """The answer shown to the user, in Uzbek."""
        if self.level == "not_uzbek":
            return _NOT_UZBEK
        lines = [f"{_HEADLINES[self.level]} ({self.score:.0%})"]
        reasons = [flag.reason for flag in self.flags]
        if not reasons and self.level != "low":
            reasons = ["Matn ma'lum firibgarlik xabarlariga o'xshaydi."]
        if reasons:
            lines += ["", "Sabablar:" if self.level != "low" else "E'tibor bering:"]
            lines += [f"• {reason}" for reason in reasons]
        lines += ["", _ADVICE[self.level]]
        return "\n".join(lines)


class ScamChecker:
    def __init__(self, model) -> None:
        self.model = model
        self._scam_column = list(model.classes_).index(1)

    @classmethod
    def load(cls, path: Path = MODEL_PATH) -> ScamChecker:
        if not path.exists():
            raise FileNotFoundError(f"No model at {path}. Train one first: python train.py")
        return cls(joblib.load(path))

    def check(self, text: str) -> Verdict:
        if detect_language(text) in ("ru", "en"):
            return Verdict(level="not_uzbek")
        clean = normalize(text)
        if not clean:
            return Verdict(level="low")

        model_score = float(self.model.predict_proba([clean])[0][self._scam_column])
        flags = find_red_flags(clean, find_urls(text))
        score = model_score
        for flag in flags:
            score += (1 - score) * (STRONG_WEIGHT if flag.strong else WEAK_WEIGHT)

        if score >= HIGH_RISK:
            level = "high"
        elif score >= SUSPICIOUS or any(flag.strong for flag in flags):
            level = "suspicious"
        else:
            level = "low"
        return Verdict(level, score, model_score, flags)
