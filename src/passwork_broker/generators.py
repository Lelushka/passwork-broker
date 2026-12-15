"""Cryptographic secret generators for blind secret creation."""

from __future__ import annotations

import secrets
import string

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

SYMBOLS = "!@#$%^&*()-_=+[]{}"


def generate_secret(
    secret_type: str = "password",
    length: int = 24,
    include_symbols: bool = True,
) -> tuple[str, dict[str, str]]:
    """Generate a secret in memory without exposing it to the caller.

    Returns ``(secret_value, public_extras)``.
    """
    kind = (secret_type or "password").strip().lower()

    if kind == "password":
        target_len = max(12, min(int(length), 128))
        required = [
            secrets.choice(string.ascii_lowercase),
            secrets.choice(string.ascii_uppercase),
            secrets.choice(string.digits),
        ]
        alphabet = string.ascii_lowercase + string.ascii_uppercase + string.digits
        if include_symbols:
            required.append(secrets.choice(SYMBOLS))
            alphabet += SYMBOLS

        chars = required + [
            secrets.choice(alphabet) for _ in range(target_len - len(required))
        ]
        secrets.SystemRandom().shuffle(chars)
        return "".join(chars), {}

    if kind == "api_token":
        nbytes = max(16, min(int(length), 128))
        return secrets.token_urlsafe(nbytes), {}

    if kind == "ssh_ed25519":
        private_key = ed25519.Ed25519PrivateKey.generate()
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.OpenSSH,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode("utf-8")
        public_key = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.OpenSSH,
            format=serialization.PublicFormat.OpenSSH,
        ).decode("utf-8")
        return private_pem, {"public_key": public_key}

    raise ValueError(
        f"Unsupported secret_type '{secret_type}'. Expected 'password', 'api_token', or 'ssh_ed25519'."
    )
