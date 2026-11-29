"""Telegram bot: people send or forward a message, and the bot says how risky it is.

Setup (once):
  1. In Telegram, open @BotFather, send /newbot and copy the token it gives you.
  2. Copy .env.example to a new file named .env and paste the token after BOT_TOKEN=
Run:
  .venv\\Scripts\\python bot.py        (stop it with Ctrl+C)
"""
from __future__ import annotations

import asyncio
import csv
import logging
import os
import sys
from datetime import datetime
from pathlib import Path

from aiogram import Bot, Dispatcher, F
from aiogram.exceptions import TelegramUnauthorizedError
from aiogram.filters import Command
from aiogram.filters.callback_data import CallbackData
from aiogram.types import CallbackQuery, InlineKeyboardMarkup, Message
from aiogram.utils.keyboard import InlineKeyboardBuilder
from aiogram.utils.token import TokenValidationError
from dotenv import load_dotenv

from scamcheck.checker import ScamChecker
from scamcheck.normalize import find_urls, normalize
from scamcheck.red_flags import link_host

PROJECT_DIR = Path(__file__).resolve().parent
FEEDBACK_FILE = PROJECT_DIR / "feedback" / "feedback.csv"
FEEDBACK_COLUMNS = ["text", "label", "category", "source", "links", "bot_verdict", "bot_score", "date"]

# ------------------------------------------------------------ texts for users
WELCOME = (
    "Assalomu alaykum! Men firibgarlik xabarlarini aniqlashga yordam beraman.\n\n"
    "Shubhali xabarni menga yozing yoki forward qiling. Men uni tekshirib, xavf darajasini "
    "va sabablarini aytaman.\n\n"
    "• Faqat o'zbek tilidagi xabarlarni tekshiraman (lotin yoki kirill yozuvida).\n"
    "• Hozircha faqat matnni tekshiraman. Rasm yoki ovozli xabar bo'lsa, matnini yozib yuboring.\n"
    "• Javobim 100% kafolat emas. SMS kod va karta ma'lumotlarini hech kimga bermang.\n\n"
    "Javobimdan keyin xabar aslida nima bo'lganini tugmalar bilan belgilashingiz mumkin. "
    "Shunda xabar matni telefon va karta raqamlarisiz saqlanadi va botni yaxshilash uchun ishlatiladi."
)
ASK_FEEDBACK = "Bu xabar aslida nima ekanini bilsangiz, belgilang 👇"
ONLY_TEXT = ("Hozircha faqat matnni tekshira olaman. Rasm yoki ovozli xabar bo'lsa, "
             "undagi matnni yozib yuboring.")
THANKS = "Rahmat! Bu botni yaxshilashga yordam beradi."
NOT_FOUND = "Asl xabar topilmadi, shuning uchun saqlab bo'lmadi."
LABEL_NAMES = {"scam": "firibgarlik", "normal": "oddiy xabar"}

log = logging.getLogger("scam-bot")
dp = Dispatcher()
dp.message.filter(F.chat.type == "private")   # answer only in private chats, not in groups


class Feedback(CallbackData, prefix="fb"):
    """Data hidden inside the feedback buttons."""
    label: str   # "scam" or "normal"


def message_text(message: Message) -> str:
    """The text to check: the message text or photo caption, plus any hidden links.

    Scam messages often hide the real link behind a word ("bu yerni bosing") or put it
    on a button. Telegram sends those links separately, so we add them back.
    """
    text = message.text or message.caption or ""
    entities = message.entities or message.caption_entities or []
    links = [entity.url for entity in entities if entity.type == "text_link" and entity.url]
    if isinstance(message.reply_markup, InlineKeyboardMarkup):
        links += [button.url for row in message.reply_markup.inline_keyboard
                  for button in row if button.url]
    return " ".join([text, *links]).strip()


def feedback_keyboard() -> InlineKeyboardMarkup:
    builder = InlineKeyboardBuilder()
    builder.button(text="🚨 Firibgarlik edi", callback_data=Feedback(label="scam"))
    builder.button(text="✅ Oddiy xabar edi", callback_data=Feedback(label="normal"))
    builder.adjust(2)
    return builder.as_markup()


def save_feedback(text: str, label: str, checker: ScamChecker) -> None:
    """Add one user-labeled example to feedback/feedback.csv.

    Only the cleaned text is saved: phone numbers, card numbers, links and @usernames
    are already replaced with tags. Link websites are kept separately for the link rules.
    """
    verdict = checker.check(text)
    FEEDBACK_FILE.parent.mkdir(exist_ok=True)
    is_new = not FEEDBACK_FILE.exists()
    with FEEDBACK_FILE.open("a", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=FEEDBACK_COLUMNS)
        if is_new:
            writer.writeheader()
        writer.writerow({
            "text": normalize(text),
            "label": label,
            "category": "",
            "source": "bot_feedback",
            "links": " ".join(sorted({link_host(url) for url in find_urls(text)} - {""})),
            "bot_verdict": verdict.level,
            "bot_score": f"{verdict.score:.2f}",
            "date": datetime.now().strftime("%Y-%m-%d %H:%M"),
        })


# ------------------------------------------------------------------ handlers
@dp.message(Command("start", "help"))
async def on_start(message: Message) -> None:
    await message.answer(WELCOME)


@dp.message(F.text | F.caption)
async def on_text(message: Message, checker: ScamChecker) -> None:
    verdict = await asyncio.to_thread(checker.check, message_text(message))
    log.info("checked a message: %s", verdict.level)   # never log the text itself (privacy)
    if verdict.level == "not_uzbek":
        await message.reply(verdict.to_text())
    else:
        await message.reply(f"{verdict.to_text()}\n\n{ASK_FEEDBACK}", reply_markup=feedback_keyboard())


@dp.message()
async def on_other(message: Message) -> None:
    await message.reply(ONLY_TEXT)


@dp.callback_query(Feedback.filter(F.label.in_(LABEL_NAMES)))
async def on_feedback(callback: CallbackQuery, callback_data: Feedback, checker: ScamChecker) -> None:
    answer = callback.message                 # the bot's reply that has the buttons
    original = answer.reply_to_message if isinstance(answer, Message) else None
    if original is None:
        await callback.answer(NOT_FOUND, show_alert=True)
        return
    save_feedback(message_text(original), callback_data.label, checker)
    log.info("feedback saved: %s", callback_data.label)
    await callback.answer(THANKS)
    verdict_text = (answer.text or "").removesuffix(ASK_FEEDBACK).rstrip()
    await answer.edit_text(
        f"{verdict_text}\n\n✔️ Siz belgiladingiz: {LABEL_NAMES[callback_data.label]}. {THANKS}"
    )


# ------------------------------------------------------------------ start-up
async def run(token: str, checker: ScamChecker) -> None:
    bot = Bot(token)
    try:
        me = await bot.get_me()
        log.info("Bot @%s is running. Open it in Telegram and send a message. Ctrl+C stops it.",
                 me.username)
        await dp.start_polling(bot, checker=checker, allowed_updates=dp.resolve_used_update_types())
    finally:
        await bot.session.close()


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    load_dotenv(PROJECT_DIR / ".env")
    token = os.getenv("BOT_TOKEN", "").strip()
    if not token:
        sys.exit("BOT_TOKEN is missing. Get a token from @BotFather in Telegram, then copy "
                 ".env.example to .env and paste the token after BOT_TOKEN=")
    try:
        checker = ScamChecker.load()
    except FileNotFoundError as error:
        sys.exit(str(error))
    try:
        asyncio.run(run(token, checker))
    except TokenValidationError:
        sys.exit("BOT_TOKEN in .env does not look like a real token. It looks like 123456789:AAH...")
    except TelegramUnauthorizedError:
        sys.exit("Telegram rejected BOT_TOKEN. Copy the token from @BotFather again.")
    except KeyboardInterrupt:
        print("Bot stopped.")


if __name__ == "__main__":
    main()
