"""Unit tests for passwork-ingest validation, duplicate detection, and confirmation store."""

from __future__ import annotations

import pytest

from passwork_broker.generators import generate_secret
from passwork_broker.ingest_policy import (
    ConfirmationStore,
    detect_secret_like_string,
    detect_secret_overwrite,
    existing_secret_fingerprint,
    extract_dedup_hints,
    find_duplicate_sibling_folder,
    find_duplicates,
    normalize_folder_name,
    suggest_logical_login,
    validate_save_payload,
    validate_tags,
    validate_update_payload,
    validate_url,
)


@pytest.mark.parametrize(
    "bad_value",
    [
        "glpat-SecretToken123456",
        "glrt-RunnerToken987654",
        "ghp_1234567890abcdef123456",
        "github_pat_11ABCDE_xyz987654321",
        "sk-proj-AbCdEf1234567890XyZ",
        "sk_live_51AbCdEf1234567890",
        "xoxb-1234567890-abcdef123456",
        "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGewQe",
        "AKIAIOSFODNN7EXAMPLE",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw",
        "-----BEGIN OPENSSH PRIVATE KEY-----",
        "Bearer my-secret-token-value",
        "Basic dXNlcjpwYXNz",
        "Token 11ab34cd56ef7890",
        "11ab34cd56ef78901234567890abcdef",
        "dXNlcm5hbWU6c2VjcmV0cGFzc3dvcmQ=",
        "svc_user:SuperSecretPass!99",
        "aB3k9Lm2pQ7xR4vN8wZ1cY5tH0jF",
        "k9x2m7p4q8r1v5w3n6j0t2y8b4c9d1e7",
        "xOPn4MzVVaiZ4ItqVY_Pr0JntdxGWdqd",
        "wXsS5MGq2mFuxf84bBW-Dr9t1EUJRg7T",
        "abc123def456ghi789jkl012",
        "key_11ab34cd56ef789012345678",
        "xK9m-pQ2r-vN4w-zY6t-hJ8f",
        "hvs.CAESIF1234567890abcdef",
        "ATATT3xFfGF0123456789abcdef",
        "y0_AgAAAABcdef1234567890",
        "AQVN1234567890abcdef_xyz",
        "dckr_pat_1234567890abcdef",
        "kL9@mP2!xQ4#vN8$",
    ],
)
def test_detect_secret_like_string_flags_tokens_and_secrets(bad_value: str):
    assert detect_secret_like_string(bad_value) is not None


@pytest.mark.parametrize(
    "good_value",
    [
        "svc_gitlab",
        "billing_ro",
        "gitlab-ci-deploy-token-prod",
        "openai-prod-api",
        "jenkins-mcp-bot",
        "jane.doe@example.com",
        "app.service+prod@corp.example.com",
        "CORP\\svc_jenkins_prod",
        "admin",
        "postgres",
        "root",
        "sa",
        "BillingServiceAccountProd",
        "MyAppServiceAccount01",
        "PassworkServiceAccount2026",
        "S3BackupServiceUser02",
        "GrafanaReadOnlyBot2026",
        "OAuth2ClientBillingProd",
        "service-account-123456@project-id.iam.gserviceaccount.com",
        "550e8400-e29b-41d4-a716-446655440000",
        "allow-host:api2.example.com",
        "https://api2.example.com:8443/v1",
    ],
)
def test_detect_secret_like_string_allows_legitimate_identifiers(good_value: str):
    assert detect_secret_like_string(good_value) is None


def test_suggest_logical_login_derivations():
    assert suggest_logical_login("GitLab — CI Deploy Token (prod)", "https://gitlab.example.com") == "gitlab-ci-deploy"
    assert suggest_logical_login("Яндекс Облако — API ключ", "https://iam.api.cloud.yandex.net") == "yandex-api-token"
    assert suggest_logical_login("", "") == "service-api-token"


def test_validate_save_payload_collects_all_missing_fields_and_errors():
    _, issues, suggested = validate_save_payload(
        vault_id="",
        name="GitLab",
        login="token",
        password="",
        url="gitlab.example.com",
        tags=["Prod", "api key"],
        description="short",
    )
    codes = {(i.field, i.code) for i in issues}
    assert ("vault_id", "required") in codes
    assert ("password", "required") in codes
    assert ("name", "missing_role") in codes
    assert ("url", "missing_scheme") in codes
    assert ("login", "generic_placeholder") in codes
    assert ("tags[0]", "tag_not_lowercase") in codes
    assert ("tags[1]", "whitespace_in_tag") in codes
    assert ("tags", "too_few_tags") in codes
    assert ("description", "too_short") in codes
    assert suggested == "gitlab-service"


def test_validate_save_payload_blocks_secret_leaks_and_embedded_creds():
    secret = "glpat-SuperRealSecret999"
    _, issues, _ = validate_save_payload(
        vault_id="v1",
        name=f"GitLab {secret}",
        login=secret,
        password=f"Bearer {secret}",
        url=f"https://user:{secret}@gitlab.example.com",
        tags=["gitlab", "prod", secret.lower()],
        description=f"CI token {secret} for deploys",
    )
    codes = {i.code for i in issues}
    assert "secret_in_name" in codes
    assert "login_duplicates_secret" in codes
    assert "credentials_in_url" in codes
    assert "secret_in_url" in codes
    assert "secret_in_description" in codes


def test_validate_save_payload_allows_valid_english_cyrillic_and_custom_secret_only():
    norm, issues, suggested = validate_save_payload(
        vault_id="v2",
        name="Биллинг PostgreSQL — только чтение (prod)",
        login="billing_ro",
        password="",
        url="postgres://db.internal.example:5432/billing",
        tags=["postgres", "биллинг", "prod", "allow-host:api2.example.com"],
        description="Доступ на чтение к БД биллинга; Auth: login+password, порт 5432",
        customs=[
            {"name": "db_password", "value": "PgSecret!4242", "type": "password"},
            {"name": "port", "value": "5432", "type": "text"},
            {"name": "public_key", "value": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA", "type": "text"},
            {"name": "endpoint", "value": "https://api2.example.com/v1", "type": "text"},
        ],
    )
    assert issues == []
    assert suggested is None
    assert norm["tags"] == ["postgres", "биллинг", "prod", "allow-host:api2.example.com"]

    # Sensitive custom field marked as type='text' must be rejected
    _, bad_custom_issues, _ = validate_save_payload(
        vault_id="v2",
        name="Stripe — Billing API (prod)",
        login="stripe-billing-api",
        password="PrimaryPassword!99",
        url="https://api.stripe.com",
        tags=["stripe", "api", "prod"],
        description="Stripe API key; Auth: Header Authorization: Bearer <password>",
        customs=[{"name": "webhook_secret", "value": "whsec_1234567890abcdef", "type": "text"}],
    )
    assert any(i.code == "secret_custom_as_text" for i in bad_custom_issues)


def test_validate_url_blocks_bad_schemes_placeholders_and_invalid_ipv4():
    for bad_url in (
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https://none",
        "http://999.1.1.1:8080",
        "https://gitlab.example.com /path",
    ):
        _, issues, _ = validate_save_payload(
            vault_id="v1",
            name="GitLab — CI Token",
            login="gitlab-ci-token",
            password="ValidPassword!123",
            url=bad_url,
            tags=["gitlab", "pat"],
            description="CI deploy token; Auth: Header PRIVATE-TOKEN: <password>",
        )
        assert any(i.field == "url" for i in issues), f"Expected url error for {bad_url}"


def test_find_duplicates_scoped_to_target_vault_and_avoids_false_positives():
    candidates = [
        {
            "id": "it_other_vault",
            "vault_id": "v_other",
            "name": "GitLab — CI Token (prod)",
            "login": "gitlab-ci-token",
            "url": "https://gitlab.example.com",
            "tags": ["gitlab", "pat", "prod"],
            "folder_id": None,
        },
        {
            "id": "it_gitlab",
            "vault_id": "v2",
            "name": "GitLab — CI Token (prod)",
            "login": "gitlab-ci-token",
            "url": "https://gitlab.example.com",
            "tags": ["gitlab", "pat", "prod"],
            "folder_id": "f1",
        },
        {
            "id": "it_payments",
            "vault_id": "v2",
            "name": "Payments API (prod)",
            "login": "payments-svc",
            "url": "https://api.example.com/payments",
            "tags": ["payments", "api", "prod"],
            "folder_id": "f1",
        },
    ]

    # Exact duplicate in v2 detected, v_other excluded, login never leaked
    dups = find_duplicates(
        candidates,
        vault_id="v2",
        name="GitLab Deploy Key",
        login="gitlab-ci-token",
        url="https://gitlab.example.com/",
        tags=["gitlab", "token", "prod"],
    )
    assert len(dups) == 1
    assert dups[0]["id"] == "it_gitlab"
    assert "same_host_and_login" in dups[0]["reasons"]
    assert "login" not in dups[0]

    # Saving same record into v_third has zero duplicates (target vault only)
    assert (
        find_duplicates(
            candidates,
            vault_id="v_third",
            name="GitLab — CI Token (prod)",
            login="gitlab-ci-token",
            url="https://gitlab.example.com",
            tags=["gitlab", "pat", "prod"],
        )
        == []
    )

    # Distinct microservice on same host (different path, name, login, specific tag) is NOT flagged
    assert (
        find_duplicates(
            candidates,
            vault_id="v2",
            name="Orders API (prod)",
            login="orders-svc",
            url="https://api.example.com/orders",
            tags=["orders", "api", "prod"],
        )
        == []
    )


def test_detect_secret_overwrite_and_update_validation():
    existing = {
        "id": "it_1",
        "name": "Billing Postgres",
        "login": "billing_ro",
        "password": "OldPassword!11",
        "url": "postgres://db.internal.example:5432",
        "tags": ["postgres", "billing"],
        "description": "Read-only billing DB access",
        "customs": [
            {"name": "replica_pass", "value": "ReplicaSecret!22", "type": "password"},
            {"name": "port", "value": "5432", "type": "text"},
        ],
    }

    assert detect_secret_overwrite(existing, new_password="NewPassword!99") == ["password"]
    assert detect_secret_overwrite(existing, new_password="OldPassword!11") == []
    assert detect_secret_overwrite(
        existing,
        new_customs=[{"name": "port", "value": "5433", "type": "text"}],
    ) == ["custom.replica_pass (removed)"]
    assert detect_secret_overwrite(
        existing,
        new_customs=[
            {"name": "replica_pass", "value": "ReplicaSecret!22", "type": "text"},
            {"name": "port", "value": "5432", "type": "text"},
        ],
    ) == ["custom.replica_pass (downgraded to text)"]
    assert (
        detect_secret_overwrite(
            existing,
            new_customs=[
                {"name": "replica_pass", "value": "ReplicaSecret!22", "type": "password"},
                {"name": "port", "value": "5433", "type": "text"},
            ],
        )
        == []
    )
    # Fail safe when existing password state is unknown
    assert detect_secret_overwrite({"id": "unknown"}, new_password="NewPassword!99") == ["password"]

    # Update validation catches login matching existing password even when password isn't passed
    _, login_issues, _ = validate_update_payload(existing, login="OldPassword!11")
    assert any(i.code == "login_duplicates_secret" for i in login_issues)

    # Update validation blocks clearing the last secret
    _, wipe_issues, _ = validate_update_payload(
        existing,
        password="",
        customs=[{"name": "port", "value": "5432", "type": "text"}],
    )
    assert any(i.code == "cannot_clear_last_secret" for i in wipe_issues)


def test_confirmation_store_single_use_ttl_and_payload_binding():
    now = [1000.0]
    store = ConfirmationStore(ttl_seconds=60.0, max_entries=2, clock=lambda: now[0])

    d1 = ConfirmationStore.compute_digest("save_duplicate", {"name": "A", "password": "RawSecretValue!1"})
    d2 = ConfirmationStore.compute_digest("save_duplicate", {"name": "B", "password": "RawSecretValue!1"})
    tok = store.issue("save_duplicate", d1)

    # Raw secret is never stored in the token table
    assert "RawSecretValue!1" not in repr(store._entries)

    # Wrong operation fails and does NOT consume token
    ok, _ = store.consume(tok, "overwrite_secret", d1)
    assert not ok

    # Mismatched payload fails and does NOT consume token
    ok, _ = store.consume(tok, "save_duplicate", d2)
    assert not ok

    # Exact match succeeds and consumes token (single-use)
    ok, err = store.consume(tok, "save_duplicate", d1)
    assert ok and err == ""
    ok_again, _ = store.consume(tok, "save_duplicate", d1)
    assert not ok_again

    # Expiry check
    tok_exp = store.issue("overwrite_secret", d1)
    now[0] += 61.0
    ok_exp, msg_exp = store.consume(tok_exp, "overwrite_secret", d1)
    assert not ok_exp
    assert "expired" in msg_exp.lower()


def test_detect_generated_secrets_and_hardened_validators():
    # Generated API tokens & passwords from passwork_broker.generators are reliably caught
    caught_tokens = sum(
        1 for _ in range(50) if detect_secret_like_string(generate_secret("api_token", 24)[0]) is not None
    )
    assert caught_tokens >= 47
    caught_pws = sum(
        1 for _ in range(50) if detect_secret_like_string(generate_secret("password", 20, True)[0]) is not None
    )
    assert caught_pws >= 48

    # IDN URL accepted; invalid ports & secret-in-URL-without-scheme blocked without echo
    assert validate_url("https://сайт.рф/api", [])[1] == []
    assert any(i.field == "url" for i in validate_url("https://gitlab.example.com:abc", [])[1])
    assert any(i.field == "url" for i in validate_url("https://gitlab.example.com:99999", [])[1])
    _, tok_url_issues = validate_url("glpat-RawSecretUrlToken1234", [])
    assert tok_url_issues[0].code == "secret_in_url"
    assert "glpat-RawSecretUrlToken1234" not in tok_url_issues[0].message

    # Tags: allow-host:* does not count toward MIN_TAGS_COUNT; strict allow-host validation; secret checked first
    assert any(i.code == "too_few_tags" for i in validate_tags(["allow-host:a.com", "allow-host:b.com"], [])[1])
    assert any(
        i.code == "invalid_allow_host"
        for i in validate_tags(["allow-host:https://user:pass@evil.com/x", "app", "prod"], [])[1]
    )
    assert any(
        i.code == "invalid_allow_host"
        for i in validate_tags(["allow-host:999.1.1.1", "app", "prod"], [])[1]
    )
    _, tok_tag_issues = validate_tags(["glpat-MixedCaseTagSecret99", "app", "prod"], [])
    assert tok_tag_issues[0].code == "secret_in_tag"
    assert "glpat-MixedCaseTagSecret99" not in tok_tag_issues[0].message

    # suggest_logical_login skips IPv4 octets and generic subdomains, transliterating Cyrillic
    assert suggest_logical_login("База данных Биллинг — Админ", "postgres://10.0.0.5:5432") == "billing-service"
    assert suggest_logical_login("Биллинг БД — чтение", "postgres://db.billing.example.com:5432") == "billing-api-token"

    # Custom text duplicating primary password, normalized name in description, embedded Bearer secret, SSH key in login
    _, hard_issues, _ = validate_save_payload(
        vault_id="v2",
        name="GitLab — CI Token (prod)",
        login="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA",
        password="MyShortPass!1",
        url="https://gitlab.example.com",
        tags=["gitlab", "prod"],
        description="gitlab ci token prod",
        customs=[
            {"name": "note", "value": "MyShortPass!1", "type": "text"},
            {"name": "port", "value": 5432, "type": "text"},
            {"name": "retries", "value": 0, "type": "text"},
        ],
    )
    codes = {i.code for i in hard_issues}
    assert "key_in_login" in codes
    assert "secret_value_as_text" in codes
    assert "duplicates_name" in codes

    # Embedded real Bearer token in description rejected, whereas placeholder '<password>' is allowed
    _, bearer_leak, _ = validate_save_payload(
        vault_id="v2",
        name="Service — API Access (prod)",
        login="svc-api-prod",
        password="PrimaryPassword!99",
        url="https://api.example.com",
        tags=["svc", "api", "prod"],
        description="Auth header: Bearer xOPn4MzVVaiZ4ItqVY_Pr0JntdxGWdqd",
    )
    assert any(i.code == "secret_in_description" for i in bearer_leak)

    # Password custom preserves leading/trailing whitespace
    norm_ws, ws_issues, _ = validate_save_payload(
        vault_id="v2",
        name="Legacy — API Access (prod)",
        login="legacy-api-prod",
        password="",
        url="https://legacy.example.com",
        tags=["legacy", "api", "prod"],
        description="Legacy system; Auth: custom header value",
        customs=[{"name": "api_secret", "value": " SpacePass!1 ", "type": "password"}],
    )
    assert ws_issues == []
    assert norm_ws["customs"] == [{"name": "api_secret", "value": " SpacePass!1 ", "type": "password"}]


def test_find_duplicates_respects_disjoint_environments_and_extract_dedup_hints():
    cands = [
        {
            "id": "it_prod",
            "vault_id": "v2",
            "name": "GitLab — CI Token (prod)",
            "login": "gitlab-ci-prod",
            "url": "https://gitlab.example.com",
            "tags": ["gitlab", "pat", "prod"],
        }
    ]
    for env, host in (
        ("dev", "gitlab-dev.example.com"),
        ("test", "gitlab-test.example.com"),
        ("qa", "gitlab-qa.example.com"),
    ):
        assert (
            find_duplicates(
                cands,
                vault_id="v2",
                name=f"GitLab — CI Token ({env})",
                login=f"gitlab-ci-{env}",
                url=f"https://{host}",
                tags=["gitlab", "pat", env],
            )
            == []
        )

    assert extract_dedup_hints("API — GitLab—CI Deploy", "https://gitlab.example.com", "gitlab-ci") == [
        "gitlab.example.com",
        "GitLab",
    ]
    # Fallback metadata-only fingerprint tracks custom_fields
    fp1 = existing_secret_fingerprint({"has_password": True, "custom_fields": [{"name": "tok", "type": "password"}]})
    fp2 = existing_secret_fingerprint({"has_password": True, "custom_fields": [{"name": "tok2", "type": "password"}]})
    assert fp1 != fp2


def test_whitespace_only_password_rejected_and_never_saved_in_save_and_update():
    # Save with whitespace-only password + secret custom field -> rejected AND normalized to ""
    norm_save, save_issues, _ = validate_save_payload(
        vault_id="v2",
        name="Stripe — Billing Webhook (prod)",
        login="stripe-billing-webhook",
        password="   ",
        url="https://api.stripe.com/v1",
        tags=["stripe", "webhook", "prod"],
        description="Stripe webhook secret; Auth: HMAC header",
        customs=[
            {"name": "signing_secret", "value": "whsec_RealSecret123456", "type": "password"}
        ],
    )
    assert any(i.field == "password" and i.code == "whitespace_only" for i in save_issues)
    assert norm_save["password"] == ""

    # Save with whitespace-only password and NO secret custom field -> required
    norm_empty, empty_issues, _ = validate_save_payload(
        vault_id="v2",
        name="Stripe — Billing Webhook (prod)",
        login="stripe-billing-webhook",
        password="   ",
        url="https://api.stripe.com/v1",
        tags=["stripe", "webhook", "prod"],
        description="Stripe webhook secret; Auth: HMAC header",
    )
    assert any(i.field == "password" and i.code == "required" for i in empty_issues)
    assert norm_empty["password"] == ""

    # Update with whitespace-only password when a secret custom field exists -> rejected, never saves "   "
    existing_with_custom = {
        "id": "it_1",
        "name": "Stripe — Billing Webhook (prod)",
        "login": "stripe-billing-webhook",
        "password": "",
        "url": "https://api.stripe.com/v1",
        "tags": ["stripe", "webhook", "prod"],
        "description": "Stripe webhook secret; Auth: HMAC header",
        "customs": [
            {"name": "signing_secret", "value": "whsec_RealSecret123456", "type": "password"}
        ],
    }
    updates, upd_issues, _ = validate_update_payload(existing_with_custom, password="   ")
    assert any(i.field == "password" and i.code == "whitespace_only" for i in upd_issues)
    assert updates.get("password") == ""

    # Update with real password containing intentional spaces around non-space chars still works
    updates_ok, ok_issues, _ = validate_update_payload(
        existing_with_custom, password=" SpacePass!99 "
    )
    assert ok_issues == []
    assert updates_ok["password"] == " SpacePass!99 "

    # Metadata-only existing item (custom_fields instead of raw customs) allows clearing password=""
    # and rejects whitespace-only password="   " with whitespace_only (not cannot_clear_last_secret)
    meta_only_existing = {
        "id": "meta_1",
        "name": "Stripe — Billing Webhook (prod)",
        "url": "https://api.stripe.com/v1",
        "tags": ["stripe", "webhook", "prod"],
        "description": "Stripe webhook secret; Auth: HMAC header",
        "has_password": False,
        "custom_fields": [{"name": "signing_secret", "type": "password"}],
    }
    upd_meta_clear, meta_clear_issues, _ = validate_update_payload(
        meta_only_existing, password=""
    )
    assert meta_clear_issues == []
    assert upd_meta_clear["password"] == ""

    upd_meta_ws, meta_ws_issues, _ = validate_update_payload(
        meta_only_existing, password="   "
    )
    assert any(i.field == "password" and i.code == "whitespace_only" for i in meta_ws_issues)
    assert upd_meta_ws["password"] == ""


def test_confirmation_store_staged_encryption_single_use_ttl_and_bounded_eviction():
    now = [500.0]
    store = ConfirmationStore(ttl_seconds=30.0, max_entries=2, clock=lambda: now[0])

    tok1 = store.stage(
        "save_duplicate",
        {"name": "Item 1", "password": "UltraPlaintextSecret!111"},
    )
    tok2 = store.stage(
        "overwrite_secret",
        {"item_id": "it_1", "updates": {"password": "UltraPlaintextSecret!222"}},
        expected_fingerprint="fp_abc",
    )

    # Plaintext secrets must never appear in memory representation
    staged_repr = repr(store._staged)
    assert "UltraPlaintextSecret!111" not in staged_repr
    assert "UltraPlaintextSecret!222" not in staged_repr

    # Eviction at max_entries=2 drops tok1 when tok3 is staged
    tok3 = store.stage(
        "save_duplicate",
        {"name": "Item 3", "password": "UltraPlaintextSecret!333"},
    )
    assert len(store._staged) == 2
    evicted, err_evicted = store.consume_staged(tok1)
    assert evicted is None
    assert "invalid or expired" in err_evicted.lower()

    # Single-use consume of tok2 decrypts exact payload + fingerprint
    staged2, err2 = store.consume_staged(tok2)
    assert err2 == ""
    assert staged2 is not None
    assert staged2.operation == "overwrite_secret"
    assert staged2.payload["updates"]["password"] == "UltraPlaintextSecret!222"
    assert staged2.expected_fingerprint == "fp_abc"

    # Re-consuming tok2 fails
    again, _ = store.consume_staged(tok2)
    assert again is None

    # TTL expiration rejects tok3
    now[0] += 31.0
    expired, err_exp = store.consume_staged(tok3)
    assert expired is None
    assert "expired" in err_exp.lower()

    # Non-string, oversized, and malformed tokens are rejected cleanly
    assert store.consume_staged(12345)[0] is None  # type: ignore[arg-type]
    assert store.consume_staged("cfm_" + ("a" * 500))[0] is None
    assert store.consume(12345, "save_duplicate", "d")[0] is False  # type: ignore[arg-type]
    assert store.consume("cfm_" + ("a" * 500), "save_duplicate", "d")[0] is False

    # max_entries <= 0 is clamped safely to 1 without crashing
    tiny_store = ConfirmationStore(max_entries=0, clock=lambda: now[0])
    tok_tiny = tiny_store.stage("save_duplicate", {"name": "X"})
    assert tiny_store.consume_staged(tok_tiny)[0] is not None


def test_find_duplicate_sibling_folder_scoping_and_unicode_normalization():
    folders = [
        {"id": "f1", "name": "Databases", "parent_id": None, "vault_id": "v2"},
        {"id": "f2", "name": "Базы   Данных", "parent_id": "f1", "vault_id": "v2"},
        {"id": "f3", "name": "Databases", "parent_id": None, "vault_id": "v3"},
        {"id": "f4", "name": "Йошкар Café", "parentId": None, "vaultId": "v2"},
    ]
    assert normalize_folder_name("  Базы   Данных  ") == "базы данных"
    assert normalize_folder_name("Йошкар Café") == normalize_folder_name("И\u0306ошкар Cafe\u0301")

    # NFC vs NFD decomposed Unicode forms match (including raw API parentId key)
    dup_nfd = find_duplicate_sibling_folder(
        folders, vault_id="v2", name="И\u0306ошкар\u00a0Cafe\u0301", parent_folder_id=None
    )
    assert dup_nfd is not None and dup_nfd["id"] == "f4"

    dup_root = find_duplicate_sibling_folder(
        folders, vault_id="v2", name="  databases ", parent_folder_id=None
    )
    assert dup_root is not None and dup_root["id"] == "f1"

    dup_child = find_duplicate_sibling_folder(
        folders, vault_id="v2", name="базы данных", parent_folder_id="f1"
    )
    assert dup_child is not None and dup_child["id"] == "f2"

    # Same name under a different parent folder is NOT a duplicate sibling
    assert (
        find_duplicate_sibling_folder(
            folders, vault_id="v2", name="Databases", parent_folder_id="f1"
        )
        is None
    )
    # Same name in a vault with no matching folder is NOT a duplicate
    assert (
        find_duplicate_sibling_folder(
            folders, vault_id="v4", name="Databases", parent_folder_id=None
        )
        is None
    )
