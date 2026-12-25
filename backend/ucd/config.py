"""Settings. Every value comes from UCD_* environment variables; passwords and keys
come from files in /run/secrets, so they never show up in `docker inspect`."""

import os
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict

SECRETS_DIR = os.environ.get("UCD_SECRETS_DIR", "/run/secrets")


class Shared(BaseSettings):
    """What more than one service needs."""

    model_config = SettingsConfigDict(
        env_prefix="UCD_", secrets_dir=SECRETS_DIR if os.path.isdir(SECRETS_DIR) else None
    )

    db_host: str = "postgres"
    db_port: int = 5432
    db_name: str = "ucd"

    wazuh_url: str = "https://wazuh:55000"
    wazuh_ca: str = "/run/wazuh-ca/root-ca.pem"


class CollectSettings(Shared):
    db_password_ingest: str
    wazuh_password_collect: str


class Settings(Shared):
    public_url: str = "https://localhost:8443"

    oidc_issuer: str = "https://localhost:8444/realms/ucd"  # as the browser sees it
    oidc_internal: str = "http://keycloak:8080/realms/ucd"  # as this server reaches it
    oidc_client_id: str = "ucd-web"
    oidc_client_secret: str
    # A login must prove one of these besides the password: one-time code, or passkey.
    oidc_mfa_methods: set[str] = {"otp", "hwk", "swk"}

    db_password_api: str
    db_password_platform: str

    valkey_host: str = "valkey"
    valkey_port: int = 6379
    valkey_password: str = ""

    token_key: str  # Fernet key that encrypts Keycloak tokens inside Valkey

    wazuh_password_enroll: str = ""
    agent_address: str = "localhost"  # name or IP address where devices reach Wazuh, port 1517
    enrollment_minutes: int = 60

    session_idle: int = 30 * 60
    session_max: int = 12 * 60 * 60
    session_recheck: int = 5 * 60  # how often Keycloak is asked if the account is still valid
    step_up_age: int = 5 * 60

    login_per_minute: int = 20
    requests_per_minute: int = 300
    writes_per_minute: int = 30


@lru_cache
def settings() -> Settings:
    return Settings()
