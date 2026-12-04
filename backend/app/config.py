from pathlib import Path
from typing import List

from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    app_env: str = "development"
    database_url: str = ""
    frontend_origin: str = "http://localhost:5173"
    api_host: str = "127.0.0.1"
    api_port: int = 8000

    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.1:8b"
    ollama_timeout: float = 120.0
    max_scan_file_size_mb: int = 5

    model_config = SettingsConfigDict(
        env_file=str(BACKEND_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    @property
    def allowed_origins(self) -> List[str]:
        origins = [
            origin.strip()
            for origin in self.frontend_origin.split(",")
            if origin.strip()
        ]
        if self.app_env == "development":
            for local_origin in ("http://localhost:5173", "http://127.0.0.1:5173"):
                if local_origin not in origins:
                    origins.append(local_origin)
        return origins


settings = Settings()
