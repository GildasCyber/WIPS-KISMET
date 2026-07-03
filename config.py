import os
from pathlib import Path
from dotenv import load_dotenv

# Charge les variables depuis le fichier .env local si présent.
ENV_PATH = Path(__file__).resolve().parent / ".env"
load_dotenv(dotenv_path=ENV_PATH)

KISMET_API_KEY = os.getenv("KISMET_API_KEY")
KISMET_WS_URL = os.getenv(
    "KISMET_WS_URL",
    f"ws://127.0.0.1:2501/eventbus/events.ws?KISMET={KISMET_API_KEY}"
)

TELEGRAM_BOT_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.getenv("TELEGRAM_CHAT_ID")
