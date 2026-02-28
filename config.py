"""OpenSecurityChampions configuration."""
import os

# Database
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./data/open_security_champions.db")

# JWT
SECRET_KEY = os.getenv("SECRET_KEY", "open-sec-champions-dev-key-change-in-production")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 480

# Server
HOST = os.getenv("HOST", "0.0.0.0")
PORT = int(os.getenv("PORT", "8000"))

# Levels (5 tiers)
LEVELS = {
    "Script Kiddie": (0, 200),
    "Packet Sniffer": (201, 500),
    "Buffer Overflower": (501, 1000),
    "Rootkit Hunter": (1001, 2000),
    "Shadow Broker": (2001, float("inf")),
}

# Difficulty multipliers
DIFFICULTY_MULTIPLIERS = {
    "beginner": 1.0,
    "intermediate": 1.5,
    "advanced": 2.0,
}

# Default admin
DEFAULT_ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
DEFAULT_ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "ChangeMe123!")
DEFAULT_ADMIN_EMAIL = os.getenv("ADMIN_EMAIL", "admin@opensecchampions.local")
