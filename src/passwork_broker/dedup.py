"""Target-vault duplicate detection for items and sibling folders."""

from __future__ import annotations

import re
import unicodedata
import urllib.parse
from difflib import SequenceMatcher
from typing import Any

from passwork_broker.guardrails import _extract_host

_WORD_SPLIT_RE = re.compile(r"[\s\-_/:—–|.,()\[\]{}]+")

_NAME_STOPWORDS = frozenset(
    {
        "the",
        "for",
        "and",
        "of",
        "to",
        "in",
        "on",
        "at",
        "a",
        "an",
        "prod",
        "production",
        "staging",
        "stage",
        "dev",
        "development",
        "test",
        "qa",
        "uat",
        "local",
        "internal",
        "corp",
        "api",
        "token",
        "pat",
        "key",
        "secret",
        "password",
        "pass",
        "cred",
        "creds",
        "credentials",
        "access",
        "auth",
        "account",
        "service",
        "svc",
        "login",
        "user",
        "bot",
        "ro",
        "rw",
        "read",
        "write",
        "readonly",
        "readwrite",
        "admin",
        "db",
        "database",
        "ssh",
        "http",
        "https",
        "mcp",
        "cli",
        "deploy",
        "ci",
        "cd",
        "токен",
        "ключ",
        "пароль",
        "доступ",
        "бд",
        "прод",
        "тест",
        "дев",
        "сервис",
    }
)

_GENERIC_TAGS = frozenset(
    {
        "prod",
        "production",
        "staging",
        "stage",
        "dev",
        "development",
        "test",
        "qa",
        "uat",
        "local",
        "sandbox",
        "internal",
        "corp",
        "global",
        "shared",
        "api",
        "token",
        "pat",
        "key",
        "secret",
        "password",
        "ssh",
        "db",
        "database",
        "http",
        "https",
        "basic",
        "bearer",
        "oauth",
        "mcp",
        "cli",
        "bot",
        "svc",
        "service",
        "readonly",
        "readwrite",
        "ro",
        "rw",
        "admin",
        "ci",
        "cd",
        "deploy",
        "updated",
    }
)

_GENERIC_LOGINS = frozenset(
    {
        "admin",
        "administrator",
        "root",
        "user",
        "postgres",
        "mysql",
        "mariadb",
        "redis",
        "mongo",
        "mongodb",
        "sa",
        "ubuntu",
        "centos",
        "debian",
        "ec2-user",
        "deploy",
        "ci",
        "service",
        "guest",
        "test",
        "default",
        "operator",
    }
)

_ENV_ALIASES: dict[str, str] = {
    "prod": "prod",
    "production": "prod",
    "прод": "prod",
    "staging": "staging",
    "stage": "staging",
    "стейдж": "staging",
    "dev": "dev",
    "development": "dev",
    "дев": "dev",
    "test": "test",
    "testing": "test",
    "тест": "test",
    "qa": "qa",
    "uat": "uat",
    "local": "local",
    "sandbox": "sandbox",
}


def _extract_envs(name: str, tags: list[str] | None) -> set[str]:
    envs: set[str] = set()
    for token in _WORD_SPLIT_RE.split(name or ""):
        canon = _ENV_ALIASES.get(token.lower())
        if canon:
            envs.add(canon)
    for tag in tags or []:
        if not isinstance(tag, str):
            continue
        for token in _WORD_SPLIT_RE.split(tag):
            canon = _ENV_ALIASES.get(token.lower())
            if canon:
                envs.add(canon)
    return envs


def _norm_text(text: str) -> str:
    tokens = [w.lower() for w in _WORD_SPLIT_RE.split(text or "") if w]
    return " ".join(tokens)


def _significant_name_tokens(text: str) -> set[str]:
    return {
        w.lower()
        for w in _WORD_SPLIT_RE.split(text or "")
        if len(w) >= 2 and w.lower() not in _NAME_STOPWORDS
    }


def _norm_url_parts(url: str) -> tuple[str | None, str]:
    host = _extract_host(url or "")
    if not host:
        return None, ""
    candidate = url.strip()
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    try:
        parsed = urllib.parse.urlsplit(candidate)
        path = parsed.path.rstrip("/").lower()
    except ValueError:
        path = ""
    return host, path


def extract_dedup_hints(name: str, url: str, login: str = "") -> list[str]:
    """Derive up to 2 high-signal search hints for large-vault duplicate lookup."""
    hints: list[str] = []
    seen: set[str] = set()

    def _add(val: str) -> None:
        clean = (val or "").strip()
        key = clean.lower()
        if len(clean) >= 3 and key not in seen:
            seen.add(key)
            hints.append(clean)

    host = _extract_host(url or "")
    if host:
        _add(host)

    for tok in _WORD_SPLIT_RE.split(name or ""):
        low = tok.lower()
        if len(tok) >= 3 and low not in _NAME_STOPWORDS:
            _add(tok)
            break

    clean_login = (login or "").strip()
    if clean_login and clean_login.lower() not in _GENERIC_LOGINS and len(hints) < 2:
        _add(clean_login)

    return hints[:2]


def find_duplicates(
    candidates: list[dict[str, Any]],
    *,
    vault_id: str,
    name: str,
    login: str,
    url: str,
    tags: list[str] | None = None,
    max_matches: int = 5,
) -> list[dict[str, Any]]:
    """Find potential duplicate items strictly inside ``vault_id``.

    Returns compact sanitized summaries (never exposing existing ``login`` or secrets).
    """
    norm_name = _norm_text(name)
    all_tokens_a = set(norm_name.split())
    sig_tokens_a = _significant_name_tokens(name)
    host_a, path_a = _norm_url_parts(url)
    login_a = (login or "").strip().lower()
    envs_a = _extract_envs(name, tags)
    specific_tags_a = {
        t.strip().lower()
        for t in (tags or [])
        if isinstance(t, str)
        and t.strip()
        and not t.strip().lower().startswith("allow-host:")
        and t.strip().lower() not in _GENERIC_TAGS
    }

    scored: list[tuple[float, dict[str, Any]]] = []

    for cand in candidates:
        cand_vault = str(cand.get("vault_id") or cand.get("vaultId") or "")
        if cand_vault and cand_vault != vault_id:
            continue

        cand_id = str(cand.get("id") or "")
        cand_name = str(cand.get("name") or "")
        cand_url = str(cand.get("url") or "")
        cand_login = str(cand.get("login") or "").strip().lower()
        cand_tags = [str(t) for t in (cand.get("tags") or []) if isinstance(t, str)]

        norm_cand_name = _norm_text(cand_name)
        all_tokens_b = set(norm_cand_name.split())
        sig_tokens_b = _significant_name_tokens(cand_name)
        sig_overlap = sig_tokens_a & sig_tokens_b
        host_b, path_b = _norm_url_parts(cand_url)
        envs_b = _extract_envs(cand_name, cand_tags)
        specific_tags_b = {
            t.strip().lower()
            for t in cand_tags
            if t.strip()
            and not t.strip().lower().startswith("allow-host:")
            and t.strip().lower() not in _GENERIC_TAGS
        }

        reasons: list[str] = []
        score = 0.0

        seq_ratio = (
            SequenceMatcher(None, norm_name, norm_cand_name).ratio()
            if norm_name and norm_cand_name
            else 0.0
        )
        sig_str_a = " ".join(sorted(sig_tokens_a))
        sig_str_b = " ".join(sorted(sig_tokens_b))
        sig_seq_ratio = (
            SequenceMatcher(None, sig_str_a, sig_str_b).ratio()
            if sig_str_a and sig_str_b
            else 0.0
        )
        has_sig_affinity = bool(sig_overlap) or sig_seq_ratio >= 0.72

        same_host = bool(host_a and host_b and host_a == host_b)
        same_login = bool(login_a and cand_login and login_a == cand_login)
        conflicting_envs = bool(envs_a and envs_b and envs_a.isdisjoint(envs_b))

        if norm_name and norm_name == norm_cand_name:
            reasons.append("exact_name")
            score += 1.0
        elif not (conflicting_envs and not same_host and not same_login):
            union_len = len(all_tokens_a | all_tokens_b)
            jaccard = (len(all_tokens_a & all_tokens_b) / union_len) if union_len else 0.0
            if (seq_ratio >= 0.78 and has_sig_affinity) or (
                jaccard >= 0.65 and len(all_tokens_a & all_tokens_b) >= 2 and bool(sig_overlap)
            ):
                reasons.append("similar_name")
                score += 0.75

        if same_host:
            if same_login:
                reasons.append("same_host_and_login")
                score += 0.95
            if path_a == path_b:
                reasons.append("same_url")
                score += 0.65
            elif has_sig_affinity:
                reasons.append("same_host_and_name")
                score += 0.65
            elif specific_tags_a & specific_tags_b:
                reasons.append("same_host_and_tags")
                score += 0.6

        if (
            same_login
            and login_a not in _GENERIC_LOGINS
            and "same_host_and_login" not in reasons
            and (sig_overlap or (specific_tags_a & specific_tags_b))
        ):
            reasons.append("same_login_and_context")
            score += 0.7

        if score >= 0.6:
            scored.append(
                (
                    score,
                    {
                        "id": cand_id,
                        "name": cand_name,
                        "url": cand_url,
                        "folder_id": cand.get("folder_id")
                        if "folder_id" in cand
                        else cand.get("folderId"),
                        "tags": cand_tags,
                        "reasons": reasons,
                    },
                )
            )

    scored.sort(key=lambda pair: (-pair[0], pair[1]["name"].lower(), pair[1]["id"]))
    return [item for _, item in scored[:max_matches]]


def normalize_folder_name(name: str) -> str:
    """Normalize a folder name for Unicode/case/whitespace-insensitive sibling comparison."""
    normalized = unicodedata.normalize("NFKC", name or "")
    return " ".join(normalized.strip().split()).casefold()


def find_duplicate_sibling_folder(
    folders: list[dict[str, Any]],
    *,
    vault_id: str,
    name: str,
    parent_folder_id: str | None = None,
) -> dict[str, Any] | None:
    """Return an existing sibling folder matching ``name`` in ``(vault_id, parent_folder_id)``."""
    target_norm = normalize_folder_name(name)
    if not target_norm:
        return None
    clean_vault = (vault_id or "").strip()
    clean_parent = (
        parent_folder_id.strip()
        if isinstance(parent_folder_id, str) and parent_folder_id.strip()
        else None
    )

    for folder in folders:
        if not isinstance(folder, dict):
            continue
        f_vault = str(folder.get("vault_id") or folder.get("vaultId") or "").strip()
        if clean_vault and f_vault and f_vault != clean_vault:
            continue
        if "parent_id" in folder:
            raw_parent = folder.get("parent_id")
        elif "parentFolderId" in folder:
            raw_parent = folder.get("parentFolderId")
        else:
            raw_parent = folder.get("parentId")
        f_parent = str(raw_parent).strip() if raw_parent else None
        if f_parent != clean_parent:
            continue
        if normalize_folder_name(str(folder.get("name") or "")) == target_norm:
            return dict(folder)

    return None
