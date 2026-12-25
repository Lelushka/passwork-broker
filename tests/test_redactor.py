"""Tests for SecretRedactor."""

from __future__ import annotations

import base64
import json
import urllib.parse

from passwork_broker.redactor import SecretRedactor


def test_scrubs_raw_url_base64_and_json_escaped():
    secret = 'My$ecret/Key+1="abc"'
    redactor = SecretRedactor()
    redactor.register(secret)

    b64 = base64.b64encode(secret.encode("utf-8")).decode("ascii")
    url_enc = urllib.parse.quote(secret, safe="")
    json_esc = 'My$ecret/Key+1=\\"abc\\"'

    payload = (
        f"raw={secret} b64={b64} url={url_enc} json={json_esc}"
    )
    scrubbed = redactor.scrub(payload)
    assert secret not in scrubbed
    assert b64 not in scrubbed
    assert url_enc not in scrubbed
    assert json_esc not in scrubbed
    assert scrubbed == "raw=[REDACTED] b64=[REDACTED] url=[REDACTED] json=[REDACTED]"


def test_scrubs_multiline_pem_and_preserves_headers():
    pem = (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
        "QyNTUxOQAAACBTestLineTwoOfPrivateKeyMaterialHere1234567890\n"
        "-----END OPENSSH PRIVATE KEY-----"
    )
    redactor = SecretRedactor()
    redactor.register(pem)

    # Full PEM scrubbed
    assert redactor.scrub(f"key:\n{pem}\ndone") == "key:\n[REDACTED]\ndone"

    # Individual body line scrubbed while header/footer untouched
    partial = (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "QyNTUxOQAAACBTestLineTwoOfPrivateKeyMaterialHere1234567890"
    )
    scrubbed_partial = redactor.scrub(partial)
    assert "-----BEGIN OPENSSH PRIVATE KEY-----" in scrubbed_partial
    assert "TestLineTwoOfPrivateKeyMaterialHere" not in scrubbed_partial
    assert "[REDACTED]" in scrubbed_partial


def test_ignores_short_secrets():
    redactor = SecretRedactor()
    redactor.register("abc")
    redactor.register("  a ")
    assert redactor.scrub("abc xyz a") == "abc xyz a"


def test_scrub_obj_nested_and_custom_replacement_override():
    redactor = SecretRedactor()
    redactor.register("token_12345")
    # Re-register with a more specific SAVED tag
    redactor.register("token_12345", replacement="[SAVED -> pw:item42]")

    data = {
        "Authorization": "Bearer token_12345",
        "items": ["ok", {"secret": "token_12345"}],
        "token_12345": "key_also_scrubbed",
    }
    scrubbed = redactor.scrub_obj(data)
    assert scrubbed == {
        "Authorization": "Bearer [SAVED -> pw:item42]",
        "items": ["ok", {"secret": "[SAVED -> pw:item42]"}],
        "[SAVED -> pw:item42]": "key_also_scrubbed",
    }


def test_scrubs_auth_scheme_payload_and_basic_pair():
    redactor = SecretRedactor()
    redactor.register("Bearer my-bearer-secret-99")
    redactor.register("Token tok-secret-77")
    redactor.register_basic_pair("svc_user", "S3cr3t!Pass")

    pair_b64 = base64.b64encode(b"svc_user:S3cr3t!Pass").decode("ascii")
    payload = (
        f"b=my-bearer-secret-99 t=tok-secret-77 "
        f"pair=svc_user:S3cr3t!Pass b64={pair_b64} hdr=Basic {pair_b64}"
    )
    scrubbed = redactor.scrub(payload)
    assert "my-bearer-secret-99" not in scrubbed
    assert "tok-secret-77" not in scrubbed
    assert "svc_user:S3cr3t!Pass" not in scrubbed
    assert pair_b64 not in scrubbed
    assert scrubbed == "b=[REDACTED] t=[REDACTED] pair=[REDACTED] b64=[REDACTED] hdr=[REDACTED]"


def test_scrubs_html_escaped_quote_plus_urlsafe_b64_and_extra_auth_schemes():
    secret = 'ApiKey my<sec&ret>+"val/1"'
    redactor = SecretRedactor()
    redactor.register(secret)
    redactor.register_basic_pair("user+1", "p@ss/word!")

    bare = 'my<sec&ret>+"val/1"'
    html_esc = "my&lt;sec&amp;ret&gt;+&quot;val/1&quot;"
    qplus = urllib.parse.quote_plus(bare)
    b64_url_unpadded = base64.urlsafe_b64encode(bare.encode("utf-8")).decode("ascii").rstrip("=")
    url_pair = f"{urllib.parse.quote('user+1', safe='')}:{urllib.parse.quote('p@ss/word!', safe='')}"

    payload = f"html={html_esc} qp={qplus} b64u={b64_url_unpadded} up={url_pair}"
    scrubbed = redactor.scrub(payload)
    assert html_esc not in scrubbed
    assert qplus not in scrubbed
    assert b64_url_unpadded not in scrubbed
    assert url_pair not in scrubbed
    assert scrubbed == "html=[REDACTED] qp=[REDACTED] b64u=[REDACTED] up=[REDACTED]"


def test_scrubs_cyrillic_utf8_json_lowercase_pct_and_crlf():
    redactor = SecretRedactor()
    cyr_secret = 'пароль"секрет/1'
    redactor.register(cyr_secret)
    redactor.register("line-alpha-111\nline-beta-222")

    utf8_json = json.dumps({"err": cyr_secret}, ensure_ascii=False)
    scrubbed_json = redactor.scrub(utf8_json)
    assert "секрет" not in scrubbed_json
    assert "[REDACTED]" in scrubbed_json

    lower_pct = urllib.parse.quote(cyr_secret, safe="").lower()
    assert redactor.scrub(f"q={lower_pct}") == "q=[REDACTED]"

    assert redactor.scrub("crlf=line-alpha-111\r\nline-beta-222") == "crlf=[REDACTED]"
