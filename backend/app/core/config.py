
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


BACKEND_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):

    # Application settings
    APP_NAME: str = "Threat Hunter"
    APP_VERSION: str = "1.0.0"
    APP_ENV: str = "development"
    DEBUG: bool = True
    API_V1_PREFIX: str = "/api/v1"

    # Database
    DATABASE_URL: str

    # Threat Intelligence
    VIRUSTOTAL_API_KEY: SecretStr = SecretStr("")
    ABUSEIPDB_API_KEY: SecretStr = SecretStr("")

    THREAT_INTEL_ENABLED: bool = True

    THREAT_INTEL_TIMEOUT: int = Field(
        default=15, gt=0
    )

    THREAT_INTEL_CACHE_TTL: int = Field(
        default=3600, gt=0
    )

    # Wazuh Integration
    WAZUH_ENABLED: bool = False

    WAZUH_INDEXER_URL: str = "https://127.0.0.1:9200"

    WAZUH_INDEXER_USERNAME: str = ""

    WAZUH_INDEXER_PASSWORD: SecretStr = SecretStr("")

    WAZUH_VERIFY_SSL: bool = True

    WAZUH_INDEX_PATTERN: str = "wazuh-alerts-*"

    WAZUH_TIMEOUT: int = Field(
        default=20, gt=0
    )

    WAZUH_BATCH_SIZE: int = Field(
        default=500, ge=1, le=1000
    )

    WAZUH_POLL_INTERVAL: int = Field(
        default=60, ge=10
    )

    # Environment configuration
    model_config = SettingsConfigDict(
        env_file=BACKEND_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()
