"""Secret/token detection heuristics, hostname checks, and logical login suggestions."""

from __future__ import annotations

import itertools
import math
import re
from collections import Counter

from passwork_broker.guardrails import _extract_host, _is_ip_address

_HOSTNAME_LABEL_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?)*$"
)
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_PLACEHOLDER_HOSTS = frozenset(
    {"none", "null", "nil", "n/a", "na", "unknown", "tbd", "todo", "url", "http", "https", "host"}
)

_AUTH_HEADER_PREFIXES = (
    "bearer ",
    "basic ",
    "token ",
    "apikey ",
    "api-key ",
    "oauth ",
    "bot ",
    "digest ",
    "aws4-hmac-sha256 ",
)

_GENERIC_LOGIN_PLACEHOLDERS = frozenset(
    {
        "-",
        "--",
        "...",
        "n/a",
        "na",
        "none",
        "null",
        "nil",
        "unknown",
        "empty",
        "placeholder",
        "todo",
        "tbd",
        "token",
        "api_token",
        "api-token",
        "apikey",
        "api_key",
        "api-key",
        "secret",
        "password",
        "passwd",
        "pass",
        "bearer",
        "pat",
        "key",
        "auth",
        "credential",
        "credentials",
    }
)

_TOKEN_PREFIX_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("glpat-", re.compile(r"^glpat-[A-Za-z0-9_\-]{6,}")),
    ("glrt-", re.compile(r"^glrt-[A-Za-z0-9_\-]{6,}")),
    ("gldt-", re.compile(r"^gldt-[A-Za-z0-9_\-]{6,}")),
    ("gloas-", re.compile(r"^gloas-[A-Za-z0-9_\-]{6,}")),
    ("glcbt-", re.compile(r"^glcbt-[A-Za-z0-9_\-]{6,}")),
    ("glimt-", re.compile(r"^glimt-[A-Za-z0-9_\-]{6,}")),
    ("ghp_", re.compile(r"^ghp_[A-Za-z0-9]{10,}")),
    ("gho_", re.compile(r"^gho_[A-Za-z0-9]{10,}")),
    ("ghu_", re.compile(r"^ghu_[A-Za-z0-9]{10,}")),
    ("ghs_", re.compile(r"^ghs_[A-Za-z0-9]{10,}")),
    ("ghr_", re.compile(r"^ghr_[A-Za-z0-9]{10,}")),
    ("github_pat_", re.compile(r"^github_pat_[A-Za-z0-9_]{10,}")),
    ("sk-", re.compile(r"^sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{12,}")),
    ("sk_live_", re.compile(r"^sk_live_[A-Za-z0-9]{10,}")),
    ("sk_test_", re.compile(r"^sk_test_[A-Za-z0-9]{10,}")),
    ("rk_live_", re.compile(r"^rk_live_[A-Za-z0-9]{10,}")),
    ("rk_test_", re.compile(r"^rk_test_[A-Za-z0-9]{10,}")),
    ("whsec_", re.compile(r"^whsec_[A-Za-z0-9+/=_\-]{10,}")),
    ("xox*", re.compile(r"^xox[baprs]-[A-Za-z0-9\-]{10,}")),
    ("xapp-", re.compile(r"^xapp-[A-Za-z0-9\-]{10,}")),
    ("AIza", re.compile(r"^AIza[0-9A-Za-z_\-]{20,}")),
    ("ya29.", re.compile(r"^ya29\.[0-9A-Za-z_\-]{20,}")),
    ("AKIA/ASIA", re.compile(r"^(?:AKIA|ASIA)[0-9A-Z]{16}$")),
    ("npm_", re.compile(r"^npm_[A-Za-z0-9]{16,}")),
    ("pypi-", re.compile(r"^pypi-[A-Za-z0-9_\-]{16,}")),
    ("hf_", re.compile(r"^hf_[A-Za-z0-9]{16,}")),
    ("dop_v1_", re.compile(r"^dop_v1_[0-9a-fA-F]{16,}")),
    ("dapi", re.compile(r"^dapi[0-9a-fA-F]{16,}")),
    ("sbp_", re.compile(r"^sbp_[0-9a-fA-F]{16,}")),
    ("shpat_", re.compile(r"^shpat_[0-9a-fA-F]{16,}")),
    ("shpca_", re.compile(r"^shpca_[0-9a-fA-F]{16,}")),
    ("SG.", re.compile(r"^SG\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")),
    ("hvs./hvb.", re.compile(r"^hv[sb]\.[A-Za-z0-9_\-]{16,}")),
    ("ATATT3x", re.compile(r"^ATATT3x[A-Za-z0-9_\-=]{16,}")),
    ("dckr_pat_", re.compile(r"^dckr_pat_[A-Za-z0-9_\-]{16,}")),
    ("lin_api_", re.compile(r"^lin_api_[A-Za-z0-9]{16,}")),
    ("ntn_", re.compile(r"^ntn_[A-Za-z0-9]{16,}")),
    ("gsk_", re.compile(r"^gsk_[A-Za-z0-9]{16,}")),
    ("pplx-", re.compile(r"^pplx-[A-Za-z0-9]{16,}")),
    ("r8_", re.compile(r"^r8_[A-Za-z0-9]{16,}")),
    ("cfat_/cfut_", re.compile(r"^cf[au]t_[A-Za-z0-9_\-]{16,}")),
    ("vcp_", re.compile(r"^vcp_[A-Za-z0-9]{16,}")),
    ("yandex-iam", re.compile(r"^t1\.9euel[A-Za-z0-9_\-.]{16,}")),
    ("yandex-api", re.compile(r"^AQVN[A-Za-z0-9_\-]{16,}")),
    ("yandex-oauth", re.compile(r"^y[01]_[A-Za-z0-9_\-]{16,}")),
    ("telegram-bot-token", re.compile(r"^\d{6,}:[A-Za-z0-9_\-]{20,}$")),
    ("JWT", re.compile(r"^eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}$")),
)

_EMBEDDED_TOKEN_RE = re.compile(
    r"(?:-----BEGIN\s+[A-Z0-9 ]+-----"
    r"|\b(?:glpat|glrt|gldt|gloas|glcbt|glimt)-[A-Za-z0-9_\-]{8,}"
    r"|\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{12,}"
    r"|\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_\-]{16,}"
    r"|\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}"
    r"|\bwhsec_[A-Za-z0-9+/=_\-]{12,}"
    r"|\bxox[baprs]-[A-Za-z0-9\-]{12,}"
    r"|\bxapp-[A-Za-z0-9\-]{12,}"
    r"|\bAIza[0-9A-Za-z_\-]{24,}"
    r"|\bya29\.[0-9A-Za-z_\-]{20,}"
    r"|\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\b(?:npm|hf|lin_api|ntn|gsk|r8|vcp)_[A-Za-z0-9]{16,}"
    r"|\b(?:pypi|pplx)-[A-Za-z0-9_\-]{16,}"
    r"|\b(?:dop_v1|sbp|shpat|shpca)_[0-9a-fA-F]{16,}"
    r"|\bdapi[0-9a-fA-F]{16,}"
    r"|\bSG\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"
    r"|\bhv[sb]\.[A-Za-z0-9_\-]{16,}"
    r"|\bATATT3x[A-Za-z0-9_\-=]{16,}"
    r"|\bdckr_pat_[A-Za-z0-9_\-]{16,}"
    r"|\bcf[au]t_[A-Za-z0-9_\-]{16,}"
    r"|\bt1\.9euel[A-Za-z0-9_\-.]{16,}"
    r"|\bAQVN[A-Za-z0-9_\-]{16,}"
    r"|\by[01]_[A-Za-z0-9_\-]{16,}"
    r"|\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"
    r"|\b\d{6,}:[A-Za-z0-9_\-]{24,})"
)

_INLINE_AUTH_LEAK_RE = re.compile(
    r"\b(?:Bearer|Basic|PRIVATE-TOKEN:?|X-Api-Key:?|ApiKey|Token)\s+([^\s,;\"'()]+)",
    re.IGNORECASE,
)
_DOC_PLACEHOLDER_RE = re.compile(
    r"^(?:<[^>]+>|\{[^}]+\}|\$\{?[A-Za-z0-9_]+\}?|\.\.\.|xxx+|token|password|secret|key|pat|base64.*)$",
    re.IGNORECASE,
)

_PURE_HEX_TOKEN_RE = re.compile(r"^[0-9a-fA-F]{24,}$")
_BASE64_PADDED_RE = re.compile(r"^[A-Za-z0-9+/_\-]{18,}={1,2}$")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
_USER_PASS_COLON_RE = re.compile(r"^([^:\s]{2,}):([^:\s]{8,})$")
_SSH_PUBKEY_PREFIXES = ("ssh-ed25519 ", "ssh-rsa ", "ecdsa-sha2-", "sk-ssh-")
_ASCII_WORD_RE = re.compile(r"[a-zA-Z0-9]+")

_CYRILLIC_TRANSLIT: dict[str, str] = {
    "а": "a", "б": "b", "в": "v", "г": "g", "д": "d", "е": "e", "ё": "e",
    "ж": "zh", "з": "z", "и": "i", "й": "y", "к": "k", "л": "l", "м": "m",
    "н": "n", "о": "o", "п": "p", "р": "r", "с": "s", "т": "t", "у": "u",
    "ф": "f", "х": "kh", "ц": "ts", "ч": "ch", "ш": "sh", "щ": "shch",
    "ъ": "", "ы": "y", "ь": "", "э": "e", "ю": "yu", "я": "ya",
}

_CYRILLIC_STOPWORDS = frozenset(
    {
        "база", "базы", "данных", "бд", "токен", "ключ", "пароль", "доступ",
        "доступа", "прод", "тест", "дев", "стейдж", "сервис", "сервисный",
        "аккаунт", "учетка", "учётка", "только", "чтение", "запись", "админ",
        "пользователь", "логин", "для", "или", "под", "при", "без",
    }
)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _char_class_count(text: str) -> int:
    has_lower = any("a" <= c <= "z" for c in text)
    has_upper = any("A" <= c <= "Z" for c in text)
    has_digit = any("0" <= c <= "9" for c in text)
    has_symbol = any(
        not c.isalnum() and c not in ("-", "_", ".", "+") for c in text
    )
    return int(has_lower) + int(has_upper) + int(has_digit) + int(has_symbol)


def _char_kind(ch: str) -> int:
    if "a" <= ch <= "z":
        return 0
    if "A" <= ch <= "Z":
        return 1
    if "0" <= ch <= "9":
        return 2
    return 3


def _char_class_transitions(text: str) -> int:
    if len(text) < 2:
        return 0
    return sum(1 for a, b in itertools.pairwise(text) if _char_kind(a) != _char_kind(b))


def _digit_alpha_transitions(text: str) -> int:
    if len(text) < 2:
        return 0
    return sum(
        1
        for a, b in itertools.pairwise(text)
        if a.isdigit() != b.isdigit() and a.isalnum() and b.isalnum()
    )


def _is_valid_hostname(host: str) -> bool:
    """Validate an IPv4/IPv6 address or ASCII/IDN domain hostname."""
    clean = (host or "").strip().lower().rstrip(".")
    if not clean or clean in _PLACEHOLDER_HOSTS:
        return False
    if any(ch.isspace() for ch in clean) or "/" in clean or "@" in clean:
        return False
    if _is_ip_address(clean):
        return True
    if _IPV4_RE.match(clean):
        return False
    if not clean.isascii():
        try:
            clean = clean.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return False
    return _HOSTNAME_LABEL_RE.match(clean) is not None


def _transliterate_cyrillic(word: str) -> str:
    return "".join(_CYRILLIC_TRANSLIT.get(ch, ch) for ch in word.lower())


def detect_secret_like_string(value: str) -> str | None:
    """Return a short reason if ``value`` looks like a token/secret instead of a username."""
    s = (value or "").strip()
    if not s:
        return None

    if "-----BEGIN " in s:
        return "PEM key/certificate block"

    lower = s.lower()
    parts = s.split()
    if len(parts) == 2 and f"{parts[0].lower()} " in _AUTH_HEADER_PREFIXES:
        scheme_word = parts[0].lower()
        rhs = parts[1].strip()
        min_rhs = 4 if scheme_word in ("bearer", "apikey", "api-key") else 8
        if len(rhs) >= min_rhs and not rhs.startswith(("—", "–", "-")):
            return f"auth header prefix '{parts[0]}'"

    for label, pattern in _TOKEN_PREFIX_PATTERNS:
        if pattern.match(s):
            return f"known token format '{label}'"

    if _UUID_RE.match(s) or _EMAIL_RE.match(s):
        return None

    if _PURE_HEX_TOKEN_RE.match(s):
        return "long hex token/hash"

    if _BASE64_PADDED_RE.match(s) and "@" not in s and "\\" not in s:
        return "base64-encoded token"

    colon_match = _USER_PASS_COLON_RE.match(s)
    if (
        colon_match
        and "://" not in s
        and not lower.startswith(("urn:", "allow-host:"))
    ):
        rhs = colon_match.group(2)
        if not _HOSTNAME_LABEL_RE.match(rhs) and _char_class_count(rhs) >= 2 and (
            len(rhs) >= 12 or _shannon_entropy(rhs) >= 3.2
        ):
            return "embedded 'user:secret' pair"

    if (
        "\\" not in s
        and "://" not in s
        and not lower.startswith(("urn:", "allow-host:"))
        and not any(ch.isspace() for ch in s)
    ):
        if len(s) >= 12 and _char_class_count(s) >= 4 and _shannon_entropy(s) >= 3.3:
            return "high-entropy generated password"

        segments = [seg for seg in re.split(r"[-_./]", s) if seg]
        for seg in segments:
            if _PURE_HEX_TOKEN_RE.match(seg):
                return "long hex token/hash"
            seg_len = len(seg)
            seg_cc = _char_class_count(seg)
            seg_ent = _shannon_entropy(seg)
            seg_tr = _char_class_transitions(seg)
            seg_da = _digit_alpha_transitions(seg)
            if seg_len >= 18 and seg_cc >= 3 and seg_ent >= 3.8 and (
                seg_tr / seg_len >= 0.42 or seg_da >= 4
            ):
                return "high-entropy random token"
            if seg_len >= 20 and seg_cc >= 2 and seg_ent >= 3.4 and seg_da >= 4:
                return "high-entropy alphanumeric token"
            if seg_len >= 32 and seg_cc >= 2 and seg_ent >= 3.8 and (
                seg_tr / seg_len >= 0.35 or seg_da >= 4
            ):
                return "long random token"

        compact = re.sub(r"[-_]", "", s)
        c_len = len(compact)
        if c_len >= 20:
            c_cc = _char_class_count(compact)
            c_ent = _shannon_entropy(compact)
            c_tr = _char_class_transitions(compact)
            c_da = _digit_alpha_transitions(compact)
            if c_cc >= 3 and c_ent >= 3.85 and (c_tr / c_len >= 0.42 or c_da >= 4):
                return "high-entropy random token"
            if c_len >= 24 and c_cc >= 2 and c_ent >= 3.5 and c_da >= 5:
                return "high-entropy alphanumeric token"

    return None


def suggest_logical_login(name: str = "", url: str = "") -> str:
    """Derive a clean, human-readable logical login suggestion from name and URL host."""
    env_words = {"prod", "production", "staging", "stage", "dev", "development", "test", "qa"}
    generic_only = {
        "api",
        "token",
        "pat",
        "key",
        "secret",
        "password",
        "pass",
        "auth",
        "ssh",
        "db",
        "access",
        "login",
        "user",
        "service",
        "svc",
        "client",
        "bot",
    }
    raw_words = [w.lower() for w in _ASCII_WORD_RE.findall(name or "")]
    filtered = [w for w in raw_words if w not in env_words and len(w) >= 2]
    has_specific = any(w not in generic_only for w in filtered)
    chosen = filtered[:3] if has_specific else []

    candidate = "-".join(chosen)[:32].strip("-")
    if candidate and candidate not in _GENERIC_LOGIN_PLACEHOLDERS:
        if "-" not in candidate and len(candidate) < 12:
            return f"{candidate}-service"
        return candidate

    generic_host_labels = {
        "www", "api", "app", "iam", "cloud", "com", "net", "org", "ru", "io",
        "example", "internal", "local", "corp", "lan", "db", "pg", "sql", "redis", "mongo",
        "mail", "smtp", "auth", "sso", "login", "admin", "prod", "dev", "stage",
        "staging", "test", "svc", "service", "vpn", "ssh", "git", "ci", "cd", "mcp",
    }
    host = _extract_host(url or "")
    if host and not _is_ip_address(host):
        parts = [
            p
            for p in host.split(".")
            if p and not p.isdigit() and p not in generic_host_labels
        ]
        if parts:
            slug = re.sub(r"[^a-z0-9]+", "-", parts[0]).strip("-")
            if slug and not slug.isdigit() and slug not in _GENERIC_LOGIN_PLACEHOLDERS:
                return f"{slug}-api-token"

    cyr_words = [
        w.lower()
        for w in re.findall(r"[а-яА-ЯёЁ]+", name or "")
        if len(w) >= 3 and w.lower() not in _CYRILLIC_STOPWORDS
    ]
    if cyr_words:
        trans = [
            re.sub(r"[^a-z0-9]+", "", _transliterate_cyrillic(w))
            for w in cyr_words[:2]
        ]
        trans = [w for w in trans if len(w) >= 2]
        if trans:
            slug = "-".join(trans)[:32].strip("-")
            if slug and slug not in _GENERIC_LOGIN_PLACEHOLDERS:
                return f"{slug}-service" if "-" not in slug else slug

    return "service-api-token"


def _extract_secret_values(
    password: str | None, customs: list[dict[str, str]] | None
) -> list[str]:
    values: list[str] = []

    def _add(raw_val: str | None) -> None:
        if not raw_val or not isinstance(raw_val, str):
            return
        stripped = raw_val.strip()
        if not stripped:
            return
        values.append(stripped)
        parts = stripped.split(None, 1)
        if len(parts) == 2 and f"{parts[0].lower()} " in _AUTH_HEADER_PREFIXES:
            payload = parts[1].strip()
            if payload:
                values.append(payload)

    _add(password)
    for entry in customs or []:
        if not isinstance(entry, dict):
            continue
        ctype = str(entry.get("type") or "text").strip().lower()
        if ctype in ("password", "totp"):
            _add(str(entry.get("value") or ""))
    return values


def _contains_any_secret(text: str, secret_values: list[str]) -> bool:
    if not text:
        return False
    for sec in secret_values:
        if len(sec) >= 6 and sec in text:
            return True
    return False


def _contains_embedded_secret(text: str, secret_values: list[str]) -> bool:
    if not text:
        return False
    if _contains_any_secret(text, secret_values) or _EMBEDDED_TOKEN_RE.search(text):
        return True
    for match in _INLINE_AUTH_LEAK_RE.finditer(text):
        rhs = match.group(1).strip().rstrip(".,;")
        if not rhs or _DOC_PLACEHOLDER_RE.match(rhs) or rhs.startswith(("{{", "<", "{", "$")):
            continue
        if detect_secret_like_string(rhs) is not None or (
            len(rhs) >= 16 and _char_class_count(rhs) >= 2 and _shannon_entropy(rhs) >= 3.4
        ):
            return True
    return False
