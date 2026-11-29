"""Check a message from the command line.

    python check.py "Salom, adashib sizga kod yubordim, menga aytib yuboring"
    python check.py        <- interactive: paste a message, then press Enter on an empty line
"""
from __future__ import annotations

import sys

from scamcheck.checker import ScamChecker, Verdict


def show(verdict: Verdict) -> None:
    print()
    print(verdict.to_text())
    flags = ", ".join(flag.code for flag in verdict.flags) or "-"
    print(f"\n[debug] model: {verdict.model_score:.0%} | red flags: {flags}\n")


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")   # print Uzbek letters and emoji correctly on Windows
    sys.stdin.reconfigure(encoding="utf-8")
    try:
        checker = ScamChecker.load()
    except FileNotFoundError as error:
        sys.exit(str(error))

    if len(sys.argv) > 1:
        show(checker.check(" ".join(sys.argv[1:])))
        return

    print("Paste a message, then press Enter on an empty line. Ctrl+C to quit.")
    while True:
        lines: list[str] = []
        try:
            while line := input("> " if not lines else "  "):
                lines.append(line)
        except (EOFError, KeyboardInterrupt):
            if lines:
                show(checker.check("\n".join(lines)))
            return
        if lines:
            show(checker.check("\n".join(lines)))


if __name__ == "__main__":
    main()
