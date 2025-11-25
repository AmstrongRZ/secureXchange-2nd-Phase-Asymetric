import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

SECRET_KEY = os.environ.get("SECRET_KEY", os.urandom(32))
DATABASE_PATH = os.environ.get("DATABASE_PATH", str(BASE_DIR / "database.db"))
KEYSTORE_PATH = os.environ.get("KEYSTORE_PATH", str(BASE_DIR / "keystore.db"))  # NoSQL for keys
UPLOAD_FOLDER = os.environ.get("UPLOAD_FOLDER", str(BASE_DIR / "static" / "uploads"))
LOG_FILE = os.environ.get("LOG_FILE", str(BASE_DIR / "securexchange.log"))
MAX_CONTENT_LENGTH = int(os.environ.get("MAX_CONTENT_LENGTH", 20 * 1024 * 1024))  # 20MB

ALLOWED_IMAGE_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "bmp", "webp"}
ALLOWED_DOC_EXTENSIONS = {"xlsx", "xls", "pdf", "txt", "doc", "docx"}
ALLOWED_EXTENSIONS = ALLOWED_IMAGE_EXTENSIONS.union(ALLOWED_DOC_EXTENSIONS)

# RSA Key Configuration
RSA_KEY_SIZE = 2048  # bits

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
