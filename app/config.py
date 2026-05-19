from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    database_url: str = "sqlite:///./data/threats.db"
    api_prefix: str = "/api/v1"
    project_root: Path = Path(__file__).resolve().parent.parent


@lru_cache
def get_settings() -> Settings:
    return Settings()
