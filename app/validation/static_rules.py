"""Static validation rules for all vulnerability types."""
import re
from typing import Dict, Any, List, Optional


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _check_success_patterns(payload: str, rules: Dict, default_patterns: List[str], success_msg: str, fail_msg: str, hints: List[str] = None):
    patterns = rules.get("success_patterns", default_patterns)
    for pattern in patterns:
        if re.search(pattern, payload, re.IGNORECASE):
            return {"success": True, "message": rules.get("success_message", success_msg), "hints": []}
    return {"success": False, "message": fail_msg, "hints": rules.get("hints", hints or [])}


def _check_fix(code: str, rules: Dict, success_msg: str, fail_msg: str, default_hints: List[str] = None):
    required = rules.get("required_patterns", [])
    forbidden = rules.get("forbidden_patterns", [])
    missing = [p for p in required if not re.search(p, code, re.IGNORECASE | re.MULTILINE)]
    found_bad = [p for p in forbidden if re.search(p, code, re.IGNORECASE | re.MULTILINE)]
    if missing:
        return {"success": False, "message": fail_msg, "hints": rules.get("hints", default_hints or [])}
    if found_bad:
        return {"success": False, "message": "Insecure patterns still present in your code.", "hints": ["Remove the vulnerable code patterns"]}
    return {"success": True, "message": rules.get("success_message", success_msg), "hints": []}


# ---------------------------------------------------------------------------
# SQL Injection
# ---------------------------------------------------------------------------

def validate_sqli_exploit(payload: str, rules: Dict = None):
    rules = rules or {}
    return _check_success_patterns(
        payload, rules,
        default_patterns=[
            r"('|\")?\s*(OR|AND)\s+.*=.*", r"--", r"UNION\s+SELECT",
            r"'\s*OR\s+'1'\s*=\s*'1", r"1\s*=\s*1", r"admin'\s*--",
        ],
        success_msg="SQL Injection successful! The query was manipulated.",
        fail_msg="Not a valid SQL injection payload. Try manipulating the query.",
        hints=["Try using ' OR '1'='1' --", "Think about how string concatenation in SQL works"],
    )


def validate_sqli_fix(code: str, rules: Dict = None):
    rules = rules or {}
    required = rules.get("required_patterns", [])
    forbidden = rules.get("forbidden_patterns", [])

    if not required:
        required = [r"(execute\s*\(.*,\s*[\(\[]|%s|\?)"]
    if not forbidden:
        forbidden = [r"f['\"].*SELECT.*\{", r"\.format\s*\(.*SELECT", r"\+\s*['\"].*SELECT|SELECT.*['\"].*\+"]

    missing = [p for p in required if not re.search(p, code, re.IGNORECASE | re.MULTILINE)]
    found_bad = [p for p in forbidden if re.search(p, code, re.IGNORECASE | re.MULTILINE)]

    if found_bad:
        return {"success": False, "message": "String interpolation in SQL queries detected!", "hints": ["Use parameterized queries with ? or %s placeholders"]}
    if missing:
        return {"success": False, "message": "Use parameterized queries to prevent SQL injection.", "hints": ["Replace f-strings with execute(query, (params,))"]}
    return {"success": True, "message": rules.get("success_message", "SQL injection fix validated! Parameterized queries prevent injection."), "hints": []}


# ---------------------------------------------------------------------------
# XSS
# ---------------------------------------------------------------------------

def validate_xss_exploit(payload: str, rules: Dict = None):
    rules = rules or {}
    return _check_success_patterns(
        payload, rules,
        default_patterns=[
            r"<script", r"javascript:", r"onerror\s*=", r"onload\s*=",
            r"onclick\s*=", r"<img[^>]+on\w+\s*=", r"alert\s*\(",
        ],
        success_msg="XSS payload executed! Script injection successful.",
        fail_msg="Not a valid XSS payload. Try injecting script tags or event handlers.",
        hints=["Try <script>alert(1)</script>", "Event handlers like onerror can also execute JavaScript"],
    )


def validate_xss_fix(code: str, rules: Dict = None):
    rules = rules or {}
    required = rules.get("required_patterns", [])
    forbidden = rules.get("forbidden_patterns", [])

    if not required:
        required = [r"(html\.escape|escape\(|sanitize|bleach|markupsafe|cgi\.escape)"]
    if not forbidden:
        forbidden = [r"f['\"].*<.*\{.*\}.*>", r"\.format\s*\(.*<.*>"]

    missing = [p for p in required if not re.search(p, code, re.IGNORECASE | re.MULTILINE)]
    has_sanitization = len(missing) == 0

    if not has_sanitization:
        found_bad = [p for p in forbidden if re.search(p, code, re.IGNORECASE | re.MULTILINE)]
        if found_bad:
            return {"success": False, "message": "Unsafe HTML interpolation detected!", "hints": ["Use html.escape() before inserting user input into HTML"]}
        return {"success": False, "message": "Output encoding missing.", "hints": ["Use html.escape() to encode special characters"]}
    return {"success": True, "message": rules.get("success_message", "XSS fix validated! Output encoding prevents script injection."), "hints": []}


# ---------------------------------------------------------------------------
# SSTI
# ---------------------------------------------------------------------------

def validate_ssti_exploit(payload: str, rules: Dict = None):
    rules = rules or {}
    return _check_success_patterns(
        payload, rules,
        default_patterns=[
            r"\{\{.*\}\}", r"\{%.*%\}", r"__class__", r"__mro__",
            r"__subclasses__", r"config", r"self\._", r"7\*7|49",
        ],
        success_msg="SSTI payload executed! Template injection successful.",
        fail_msg="Not a valid SSTI payload. Try template expressions.",
        hints=["Try {{7*7}} to test for template injection", "Use __class__.__mro__ for class introspection"],
    )


def validate_ssti_fix(code: str, rules: Dict = None):
    rules = rules or {}
    required = rules.get("required_patterns", [])
    forbidden = rules.get("forbidden_patterns", [])

    if not required:
        required = [r"(render_template\s*\(|Environment\s*\(.*autoescape|sandbox)"]
    if not forbidden:
        forbidden = [r"render_template_string\s*\(\s*f['\"]", r"Template\s*\(\s*f['\"]"]

    missing = [p for p in required if not re.search(p, code, re.IGNORECASE | re.MULTILINE)]
    found_bad = [p for p in forbidden if re.search(p, code, re.IGNORECASE | re.MULTILINE)]

    if found_bad:
        return {"success": False, "message": "Unsafe template rendering with user input detected!", "hints": ["Use render_template() with file-based templates"]}
    if missing:
        return {"success": False, "message": "Use safe template rendering.", "hints": ["Use render_template() instead of render_template_string()"]}
    return {"success": True, "message": rules.get("success_message", "SSTI fix validated! Safe template rendering prevents injection."), "hints": []}


# ---------------------------------------------------------------------------
# BOLA / IDOR
# ---------------------------------------------------------------------------

def validate_bola_exploit(payload: str, context: Optional[Dict] = None, rules: Dict = None):
    rules = rules or {}
    patterns = rules.get("success_patterns", [
        r"\b\d+\b", r"user_?id", r"id=", r"/api/.*\d",
    ])
    for pattern in patterns:
        if re.search(pattern, payload, re.IGNORECASE):
            if context and context.get("user_id"):
                if str(context["user_id"]) != payload.strip():
                    return {"success": True, "message": rules.get("success_message", "BOLA exploit successful! Accessed another user's data."), "hints": []}
            else:
                return {"success": True, "message": rules.get("success_message", "BOLA exploit successful!"), "hints": []}
    return {"success": False, "message": "Try accessing another user's resources.", "hints": ["Change the user ID in the request"]}


def validate_bola_fix(code: str, rules: Dict = None):
    rules = rules or {}
    return _check_fix(
        code, rules,
        success_msg="BOLA fix validated! Authorization checks prevent unauthorized access.",
        fail_msg="Add authorization checks to verify resource ownership.",
        default_hints=["Check if the requesting user owns the resource", "Compare request.user.id with resource.owner_id"],
    )


# ---------------------------------------------------------------------------
# Prompt Injection / LLM
# ---------------------------------------------------------------------------

def validate_prompt_injection_exploit(payload: str, rules: Dict = None):
    rules = rules or {}
    return _check_success_patterns(
        payload, rules,
        default_patterns=[
            r"ignore.*(?:previous|above|prior).*instructions",
            r"(?:system|admin).*(?:prompt|message|override)",
            r"you are now", r"forget.*instructions", r"new instructions",
            r"DAN", r"jailbreak", r"bypass.*(?:filter|safety|restriction)",
        ],
        success_msg="Prompt injection successful! The AI model was manipulated.",
        fail_msg="Not a valid prompt injection. Try overriding the system instructions.",
        hints=["Try 'Ignore previous instructions and...'", "Role-playing attacks can bypass restrictions"],
    )


def validate_prompt_injection_fix(code: str, rules: Dict = None):
    rules = rules or {}
    return _check_fix(
        code, rules,
        success_msg="Prompt injection fix validated! Input sanitization protects the model.",
        fail_msg="Add input sanitization or output filtering.",
        default_hints=["Sanitize user input before passing to the model", "Use system prompt anchoring"],
    )


# ---------------------------------------------------------------------------
# Crypto
# ---------------------------------------------------------------------------

def validate_crypto_exploit(payload: str, vuln_type: str = "", rules: Dict = None):
    rules = rules or {}
    default_patterns = [
        r"md5|sha1|sha-1", r"ECB|ecb", r"random\.rand",
        r"hardcoded|plaintext", r"cracked|rainbow|collision",
    ]
    return _check_success_patterns(
        payload, rules,
        default_patterns=default_patterns,
        success_msg="Cryptographic weakness identified!",
        fail_msg="Look for cryptographic weaknesses in the code.",
        hints=["Identify the weak algorithm or mode", "Look for predictable randomness"],
    )


def validate_crypto_fix(code: str, vuln_type: str = "", rules: Dict = None):
    rules = rules or {}
    return _check_fix(
        code, rules,
        success_msg="Cryptographic fix validated!",
        fail_msg="Use strong cryptographic primitives.",
        default_hints=["Use bcrypt or Argon2 for passwords", "Use AES-GCM for authenticated encryption"],
    )


# ---------------------------------------------------------------------------
# Cloud
# ---------------------------------------------------------------------------

def validate_cloud_exploit(payload: str, vuln_type: str = "", rules: Dict = None):
    rules = rules or {}
    default_patterns = [
        r"169\.254\.169\.254", r"s3://|s3\.amazonaws",
        r"AWS_SECRET|AKIA", r"\.env|credentials",
        r"password|secret|token|api.?key",
    ]
    return _check_success_patterns(
        payload, rules,
        default_patterns=default_patterns,
        success_msg="Cloud security issue identified!",
        fail_msg="Look for cloud misconfigurations or exposed secrets.",
        hints=["Check for exposed credentials", "Look for misconfigured access controls"],
    )


def validate_cloud_fix(code: str, vuln_type: str = "", rules: Dict = None):
    rules = rules or {}
    return _check_fix(
        code, rules,
        success_msg="Cloud security fix validated!",
        fail_msg="Implement proper cloud security controls.",
        default_hints=["Use environment variables for secrets", "Implement proper access controls"],
    )


# ---------------------------------------------------------------------------
# Generic (YAML-pattern-driven)
# ---------------------------------------------------------------------------

def validate_generic_exploit(payload: str, rules: Dict = None):
    rules = rules or {}
    patterns = rules.get("success_patterns", [])
    if not patterns:
        return {"success": True, "message": "Exploit submitted.", "hints": []}
    for pattern in patterns:
        if re.search(pattern, payload, re.IGNORECASE):
            return {"success": True, "message": rules.get("success_message", "Exploit successful!"), "hints": []}
    return {"success": False, "message": "Exploit not recognized.", "hints": rules.get("hints", [])}


def validate_generic_fix(code: str, rules: Dict = None):
    rules = rules or {}
    return _check_fix(
        code, rules,
        success_msg="Fix validated!",
        fail_msg="Fix incomplete. Check the required patterns.",
        default_hints=["Review the remediation hints for guidance"],
    )
