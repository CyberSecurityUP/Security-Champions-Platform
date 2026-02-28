# OpenSecurityChampions

Open-source security training platform. Learn offensive and defensive security through hands-on exploitation and remediation of real-world vulnerabilities.

## Features

- **15 security labs** across 5 categories (Web, API, Crypto, LLM/AI, Cloud)
- **Two-phase learning**: Exploit the vulnerability first, then write the fix
- **Static code validation** with regex-based pattern matching
- **Points & levels**: Score points, climb 5 levels from Script Kiddie to Shadow Broker
- **Leaderboard**: Compete with other learners
- **CodeMirror editor** with syntax highlighting for code remediation
- **Admin panel**: Manage users and view submissions

## Quick Start

```bash
# Install dependencies
pip install -r requirements.txt

# Run the server
python3 run.py
```

The server starts at **http://localhost:8000**

## Default Admin Account

- **Username**: `admin`
- **Password**: `ChangeMe123!`

## Lab Categories

| Category | Labs | Topics |
|----------|------|--------|
| Web Security | 5 | SQLi, XSS, CSRF, Path Traversal, SSTI |
| API Security | 3 | BOLA/IDOR, API Key Exposure, GraphQL |
| Cryptography | 3 | Weak Hashing, Hardcoded Keys, Broken RNG |
| LLM/AI Security | 2 | Prompt Injection, Jailbreak Techniques |
| Cloud Security | 2 | Exposed Secrets, S3 Misconfiguration |

## Running Tests

```bash
pytest -v
```

## Tech Stack

- **Backend**: FastAPI + SQLAlchemy + SQLite
- **Frontend**: Jinja2 + CodeMirror 5
- **Auth**: JWT + bcrypt

## License

MIT License - see [LICENSE](LICENSE) for details.
