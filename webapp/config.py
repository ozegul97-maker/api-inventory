from __future__ import annotations

import os
import secrets
from dataclasses import dataclass, replace
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    secret_key: str
    max_upload_mb: int = 100
    allow_registration: bool = False     # the first account can always register
    cookie_secure: bool = False          # set APIINV_COOKIE_SECURE=1 when served over HTTPS
    max_users: int = 0                   # 0 = no limit (APIINV_MAX_USERS)
    max_projects: int = 20               # per user (APIINV_MAX_PROJECTS)
    max_spec_mb: int = 10                # API spec file size limit (APIINV_MAX_SPEC_MB)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "apiinventory.db"

    @property
    def tmp_dir(self) -> Path:
        return self.data_dir / "tmp"

    def with_overrides(self, **kw) -> "Settings":
        return replace(self, **kw)


def load_settings(data_dir=None) -> Settings:
    """Everything the app stores lives in one folder (default ./data)."""
    folder = Path(data_dir or os.environ.get("APIINV_DATA", "data")).resolve()
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "tmp").mkdir(exist_ok=True)

    key = os.environ.get("APIINV_SECRET", "")
    if not key:
        key_file = folder / "secret.key"
        if key_file.exists():
            key = key_file.read_text().strip()
        else:
            key = secrets.token_hex(32)
            key_file.write_text(key)
            try:
                key_file.chmod(0o600)
            except OSError:
                pass
    return Settings(
        data_dir=folder, secret_key=key,
        max_upload_mb=int(os.environ.get("APIINV_MAX_UPLOAD_MB", "100")),
        allow_registration=os.environ.get("APIINV_ALLOW_REGISTRATION") == "1",
        cookie_secure=os.environ.get("APIINV_COOKIE_SECURE") == "1",
        max_users=int(os.environ.get("APIINV_MAX_USERS", "0")),
        max_projects=int(os.environ.get("APIINV_MAX_PROJECTS", "20")),
        max_spec_mb=int(os.environ.get("APIINV_MAX_SPEC_MB", "10")),
    )
