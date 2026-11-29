# Uzbek scam checker

Checks a message written in Uzbek (Latin or Cyrillic script) and says whether it looks like a scam, with the reasons in Uzbek.

## How it works

| Part | File | Job |
|---|---|---|
| Cleaner | `scamcheck/normalize.py` | Cyrillic to Latin, one apostrophe style for o'/g', hides links, phone and card numbers |
| Model | `train.py` | TF-IDF + Logistic Regression: gives a scam probability |
| Red flags | `scamcheck/red_flags.py` | Rules that explain *why*: asks for an SMS code, fake Click link, upfront payment... |
| Checker | `scamcheck/checker.py` | Combines the model and the red flags into 🔴 / 🟡 / 🟢 |
| Bot | `bot.py` | Telegram bot: checks messages people send or forward, collects feedback |

## Run

```powershell
uv venv --python 3.12 .venv          # once
uv pip install -r requirements.txt   # once
.venv\Scripts\python train.py
.venv\Scripts\python check.py "Salom, adashib sizga kod yubordim, menga aytib yuboring"
.venv\Scripts\python check.py        # interactive mode
```

## Telegram bot

1. In Telegram, open **@BotFather**, send `/newbot`, and choose a name and a username ending in `bot`. Copy the token it gives you.
2. Copy `.env.example` to a new file named `.env` and paste the token after `BOT_TOKEN=`. Never share the token: whoever has it controls your bot.
3. Run `.venv\Scripts\python bot.py`. The bot works only while this terminal stays open. Ctrl+C stops it.

What the bot does:
- Checks text messages and photo captions, including forwarded messages and links hidden behind words or buttons.
- Answers only in private chats, never in groups.
- Russian or English messages get a polite "Uzbek only" reply. For photos and voice messages, it asks for the text.
- Under each answer there are two buttons: "Firibgarlik edi" / "Oddiy xabar edi". A tap saves the cleaned message (phone numbers, card numbers, links and @usernames replaced with tags) to `feedback/feedback.csv`.

**Feedback is not used for training automatically.** People can tap the wrong button, by mistake or on purpose. Open `feedback/feedback.csv`, fix wrong labels, fill in `category`, delete junk and real names, then copy the good rows into a CSV file in `data/` and run `train.py` again.

## Data

Put CSV files (saved as "CSV UTF-8") in `data/`. Every CSV file there is used for training.

| Column | Example values |
|---|---|
| `text` | the message |
| `label` | `scam` or `normal` |
| `category` | `sms_code`, `vote`, `fake_bank`, `prize`, `job_abroad`, `impersonation`, `chat`, `bank_notice`... |
| `source` | `family`, `bank_channel`, `news`, `synthetic`... |

`data/seed_examples.csv` holds 82 made-up messages (`source=synthetic`) so the code can run. They are not real data.

Before you save a real message:
- Remove real names, phone numbers and card numbers.
- Ask the person who received it for permission.

Also collect normal messages that look a bit like scams: real bank SMS, real ads, real job posts. They teach the model that words like "karta" or "kod" alone do not mean scam.

Once there are 100+ real messages, `train.py` tests on real messages only.
