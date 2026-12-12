from pathlib import Path
from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


BACKEND_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    APP_NAME: str = "Threat Hunter"
    APP_VERSION: str = "1.0.0"
    APP_ENV: str = "development"
    DEBUG: bool = True
    API_V1_PREFIX: str = "/api/v1"

    DATABASE_URL: str

    # Threat Intelligence
    VIRUSTOTAL_API_KEY: SecretStr = SecretStr("")
    ABUSEIPDB_API_KEY: SecretStr = SecretStr("")

    THREAT_INTEL_ENABLED: bool = True
    THREAT_INTEL_TIMEOUT: int = Field(default=15, gt=0)
    THREAT_INTEL_CACHE_TTL: int = Field(default=3600, gt=0)

    model_config = SettingsConfigDict(
        env_file=BACKEND_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )


settings = Settings()