from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    github_token: str
    github_webhook_secret: str
    github_base_url: str = "https://github.tools.sap/api/v3"
    review_model: str = "claude-sonnet-5"
    faiss_index_path: str = "./faiss_index"

    model_config = {
        "env_file": ".env",
        "env_file_encoding": "utf-8",
    }


settings = Settings()
