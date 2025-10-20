import secrets
import string
import math
import re
from typing import Tuple

from telegram import Update, BotCommand, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import (
    ApplicationBuilder,
    CommandHandler,
    MessageHandler,
    ContextTypes,
    CallbackQueryHandler,
    filters,
)

# 🔐 Ваш токен от BotFather
BOT_TOKEN = "8432164643:AAHeAR8hN51w_jF7QdGot1EnYP6685NpHaM"

# ====== Часто используемые пароли ======
COMMON_PASSWORDS = {
    "123456", "password", "123456789", "12345", "12345678", "qwerty",
    "abc123", "football", "monkey", "letmein", "dragon", "111111",
    "baseball", "iloveyou", "trustno1", "1234567"
}

# ====== Утилиты ======
def escape_markdown_v2(text: str) -> str:
    """Экранирует спецсимволы MarkdownV2"""
    escape_chars = r'\_*[]()~`>#+-=|{}.!'
    return ''.join(f'\\{c}' if c in escape_chars else c for c in text)

def estimate_entropy(password: str) -> float:
    pool = 0
    if re.search(r'[a-z]', password): pool += 26
    if re.search(r'[A-Z]', password): pool += 26
    if re.search(r'[0-9]', password): pool += 10
    if re.search(r'[^A-Za-z0-9]', password): pool += 32
    return len(password) * math.log2(pool) if pool else 0.0

def analyze_password(password: str) -> Tuple[str, dict]:
    feedback = []
    metrics = {}
    length = len(password)
    metrics['length'] = length

    if length < 8:
        feedback.append("Слишком короткий — рекомендуется >= 12 символов.")
    elif length < 12:
        feedback.append("Неплохо, но лучше >= 12 символов.")
    else:
        feedback.append("Длина хорошая.")

    lowered = password.lower()
    metrics['common_password'] = lowered in COMMON_PASSWORDS
    if metrics['common_password']:
        feedback.append("Пароль входит в список часто используемых.")

    metrics['repeated'] = bool(re.fullmatch(r'(.)\1*', password))
    if metrics['repeated']:
        feedback.append("Пароль состоит из одного повторяющегося символа.")

    sequences = any(re.search(pat, lowered) for pat in [
        r'(?i)(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)',
        r'(012|123|234|345|456|567|678|789)'
    ])
    metrics['sequence'] = sequences
    if sequences:
        feedback.append("Обнаружены простые последовательности (abc / 123).")

    classes = sum(bool(re.search(p, password)) for p in [r'[a-z]', r'[A-Z]', r'[0-9]', r'[^A-Za-z0-9]'])
    metrics['char_classes'] = classes
    if classes < 3:
        feedback.append("Используйте минимум 3 типа символов.")
    else:
        feedback.append("Набор символов разнообразен — хорошо.")

    entropy = estimate_entropy(password)
    metrics['entropy_bits'] = round(entropy, 2)
    if entropy < 40:
        feedback.append(f"Низкая энтропия ({metrics['entropy_bits']} бит).")
    elif entropy < 60:
        feedback.append(f"Умеренная энтропия ({metrics['entropy_bits']} бит).")
    else:
        feedback.append(f"Хорошая энтропия ({metrics['entropy_bits']} бит).")

    score = 0
    if not metrics['common_password']: score += 1
    if not metrics['repeated']: score += 1
    if not metrics['sequence']: score += 1
    if classes >= 3: score += 1
    score += 2 if entropy >= 60 else 1 if entropy >= 40 else 0
    metrics['score'] = score

    human = "Очень надёжный" if score >= 5 else "Средний" if score >= 3 else "Слабый"
    return human, {**metrics, "feedback": feedback}

def generate_password(length: int = 16, use_lower=True, use_upper=True, use_digits=True, use_symbols=True) -> str:
    pool = ''
    if use_lower: pool += string.ascii_lowercase
    if use_upper: pool += string.ascii_uppercase
    if use_digits: pool += string.digits
    if use_symbols: pool += "!@#$%^&*()-_=+[]{};:,.<>/?|"
    if not pool:
        raise ValueError("Пустой набор символов.")
    return ''.join(secrets.choice(pool) for _ in range(length))

# ====== Команды ======
async def start(update: Update, context: ContextTypes.DEFAULT_TYPE):
    keyboard = [
        [InlineKeyboardButton("🔐 Сгенерировать пароль", callback_data="generate")],
        [InlineKeyboardButton("🧠 Проверить пароль", callback_data="check")],
        [InlineKeyboardButton("ℹ️ Помощь / Команды", callback_data="help")]
    ]
    reply_markup = InlineKeyboardMarkup(keyboard)
    text = "👋 Привет! Я бот для *генерации* и *анализа паролей*.\n\nВыберите действие ниже 👇"
    await update.message.reply_text(escape_markdown_v2(text), reply_markup=reply_markup, parse_mode="MarkdownV2")

async def button_handler(update: Update, context: ContextTypes.DEFAULT_TYPE):
    query = update.callback_query
    await query.answer()
    if query.data == "generate":
        pwd = generate_password()
        text = f"Ваш новый пароль:\n{pwd}"
        await query.edit_message_text(escape_markdown_v2(text), parse_mode="MarkdownV2")
    elif query.data == "check":
        text = "Введите пароль командой:\n/check <ваш_пароль>"
        await query.edit_message_text(escape_markdown_v2(text), parse_mode="MarkdownV2")
    elif query.data == "help":
        await help_cmd_callback(query)

async def generate_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    args = context.args
    try:
        length = int(args[0]) if args else 16
        if length <= 0 or length > 256:
            await update.message.reply_text("Длина должна быть от 1 до 256.")
            return
    except ValueError:
        await update.message.reply_text("Ошибка: укажите длину пароля целым числом.")
        return

    pwd = generate_password(length=length)
    text = f"Ваш пароль ({length} символов):\n{pwd}"
    await update.message.reply_text(escape_markdown_v2(text), parse_mode="MarkdownV2")

async def generate_opts_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Расширенная генерация пароля с параметрами: length, lower, upper, digits, symbols"""
    args = context.args
    opts = {"length": 16, "lower": 1, "upper": 1, "digits": 1, "symbols": 1}
    for token in args:
        if "=" in token:
            k, v = token.split("=", 1)
            if k in opts:
                try:
                    opts[k] = int(v)
                except ValueError:
                    pass
    length = max(1, min(256, opts["length"]))
    pwd = generate_password(
        length=length,
        use_lower=bool(opts["lower"]),
        use_upper=bool(opts["upper"]),
        use_digits=bool(opts["digits"]),
        use_symbols=bool(opts["symbols"])
    )
    text = f"Сгенерировано {length} символов:\n{pwd}"
    await update.message.reply_text(escape_markdown_v2(text), parse_mode="MarkdownV2")

async def check_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    args = context.args
    if not args:
        await update.message.reply_text("Использование: /check <пароль>")
        return
    password = " ".join(args)
    human, details = analyze_password(password)

    msg = [f"*Оценка:* {human}",
           f"*Баллы:* {details['score']}",
           f"*Длина:* {details['length']}",
           f"*Классы символов:* {details['char_classes']}",
           f"*Энтропия:* {details['entropy_bits']} бит",
           "\n*Рекомендации:*"]
    for fb in details.get("feedback", []):
        msg.append(f"- {fb}")

    text = "\n".join(msg)
    await update.message.reply_text(escape_markdown_v2(text), parse_mode="MarkdownV2")

async def help_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE):
    text = (
        "🛠 Доступные команды:\n\n"
        "/generate — сгенерировать пароль (16 символов по умолчанию)\n"
        "/generate_opts length=20 lower=1 upper=1 digits=1 symbols=1 — расширенная генерация\n"
        "/check <пароль> — проверить надёжность пароля\n"
        "/start — открыть интерактивное меню\n"
    )
    await update.message.reply_text(escape_markdown_v2(text), parse_mode="MarkdownV2")

async def help_cmd_callback(query):
    text = (
        "🛠 Доступные команды:\n\n"
        "/generate — сгенерировать пароль (16 символов по умолчанию)\n"
        "/generate_opts length=20 lower=1 upper=1 digits=1 symbols=1 — расширенная генерация\n"
        "/check <пароль> — проверить надёжность пароля\n"
        "/start — открыть интерактивное меню\n"
    )
    await query.edit_message_text(escape_markdown_v2(text), parse_mode="MarkdownV2")

async def unknown(update: Update, context: ContextTypes.DEFAULT_TYPE):
    await update.message.reply_text("Неизвестная команда. Введите /start.")

# ====== Запуск ======
def main():
    app = ApplicationBuilder().token(BOT_TOKEN).build()

    # Меню команд
    commands = [
        BotCommand("start", "Показать меню и помощь"),
        BotCommand("generate", "Сгенерировать пароль (16 символов)"),
        BotCommand("generate_opts", "Сгенерировать пароль с опциями"),
        BotCommand("check", "Проверить надёжность пароля"),
        BotCommand("help", "Справка по командам")
    ]

    async def set_commands(app):
        await app.bot.set_my_commands(commands)
        print("✅ Меню команд установлено.")

    app.post_init = set_commands

    # Обработчики
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("generate", generate_cmd))
    app.add_handler(CommandHandler("generate_opts", generate_opts_cmd))
    app.add_handler(CommandHandler("check", check_cmd))
    app.add_handler(CommandHandler("help", help_cmd))
    app.add_handler(CallbackQueryHandler(button_handler))
    app.add_handler(MessageHandler(filters.COMMAND, unknown))

    print("✅ Бот запущен. Ожидание команд...")
    app.run_polling()

if __name__ == "__main__":
    main()
