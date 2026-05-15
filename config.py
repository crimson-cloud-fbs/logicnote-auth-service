"""Auth Service configuration."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    firebase_credentials_path: str = ""
    redis_url: str = "redis://localhost:6379/0"
    service_name: str = "auth-service"


def get_settings() -> Settings:
    return Settings()
