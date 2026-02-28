"""Validation engine: routes exploit/remediation to the correct validator."""
import re
from typing import Dict, Any, List, Optional

from app.validation.static_rules import (
    validate_sqli_exploit, validate_sqli_fix,
    validate_xss_exploit, validate_xss_fix,
    validate_ssti_exploit, validate_ssti_fix,
    validate_bola_exploit, validate_bola_fix,
    validate_prompt_injection_exploit, validate_prompt_injection_fix,
    validate_crypto_exploit, validate_crypto_fix,
    validate_cloud_exploit, validate_cloud_fix,
    validate_generic_exploit, validate_generic_fix,
)

CRYPTO_VULN_TYPES = {"weak_hashing", "hardcoded_keys", "broken_rng"}
CLOUD_VULN_TYPES = {"exposed_secrets", "s3_misconfiguration"}
LLM_VULN_TYPES = {"prompt_injection", "llm_jailbreak"}


def validate_exploit(
    lab_slug: str, payload: str, context: Optional[Dict[str, Any]], lab_def: Dict[str, Any]
) -> Dict[str, Any]:
    vuln_type = lab_def.get("vuln_type", "").lower()
    exploit_rules = lab_def.get("exploit_validation", {})

    if vuln_type == "sqli" or "sql" in vuln_type:
        return validate_sqli_exploit(payload, exploit_rules)
    elif vuln_type == "xss":
        return validate_xss_exploit(payload, exploit_rules)
    elif vuln_type == "ssti":
        return validate_ssti_exploit(payload, exploit_rules)
    elif vuln_type == "bola" or vuln_type == "idor":
        return validate_bola_exploit(payload, context, exploit_rules)
    elif vuln_type in LLM_VULN_TYPES or "prompt" in vuln_type or "llm" in vuln_type:
        return validate_prompt_injection_exploit(payload, exploit_rules)
    elif vuln_type in CRYPTO_VULN_TYPES:
        return validate_crypto_exploit(payload, vuln_type, exploit_rules)
    elif vuln_type in CLOUD_VULN_TYPES:
        return validate_cloud_exploit(payload, vuln_type, exploit_rules)
    else:
        return validate_generic_exploit(payload, exploit_rules)


def validate_remediation(
    lab_slug: str, code: str, lab_def: Dict[str, Any]
) -> Dict[str, Any]:
    vuln_type = lab_def.get("vuln_type", "").lower()
    remediation_rules = lab_def.get("remediation_validation", {})

    if vuln_type == "sqli" or "sql" in vuln_type:
        return validate_sqli_fix(code, remediation_rules)
    elif vuln_type == "xss":
        return validate_xss_fix(code, remediation_rules)
    elif vuln_type == "ssti":
        return validate_ssti_fix(code, remediation_rules)
    elif vuln_type == "bola" or vuln_type == "idor":
        return validate_bola_fix(code, remediation_rules)
    elif vuln_type in LLM_VULN_TYPES or "prompt" in vuln_type or "llm" in vuln_type:
        return validate_prompt_injection_fix(code, remediation_rules)
    elif vuln_type in CRYPTO_VULN_TYPES:
        return validate_crypto_fix(code, vuln_type, remediation_rules)
    elif vuln_type in CLOUD_VULN_TYPES:
        return validate_cloud_fix(code, vuln_type, remediation_rules)
    else:
        return validate_generic_fix(code, remediation_rules)


def check_required_patterns(code: str, patterns: List[str]) -> List[str]:
    return [p for p in patterns if not re.search(p, code, re.IGNORECASE | re.MULTILINE)]


def check_forbidden_patterns(code: str, patterns: List[str]) -> List[str]:
    return [p for p in patterns if re.search(p, code, re.IGNORECASE | re.MULTILINE)]
