"""Single source of deployment config. Everything reads `settings`.

The values live in one place, `[tool.fraudscan]` in pyproject.toml. Precedence:
an environment variable (FRAUDSCAN_DOMAIN=...) wins over the pyproject table,
which wins over the field default. So the repo ships placeholders in pyproject,
and an operator sets the real domain/IP/keys through the environment (the systemd
unit's Environment= lines), keeping nothing personal in git.
"""

from __future__ import annotations

import pathlib
from typing import Literal

from pydantic import AliasChoices, Field, IPvAnyAddress
from pydantic_settings import (
    BaseSettings,
    PydanticBaseSettingsSource,
    PyprojectTomlConfigSettingsSource,
    SettingsConfigDict,
)

_PYPROJECT = pathlib.Path(__file__).resolve().parent.parent / "pyproject.toml"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="FRAUDSCAN_",
        pyproject_toml_table_header=("tool", "fraudscan"),
        extra="ignore",
    )

    # --- per deployment ---
    domain: str = "dns.example.com"
    public_ip: IPvAnyAddress = Field(default="203.0.113.10")
    acme_email: str = "you@example.com"
    cert_mode: Literal["doh", "full"] = "doh"
    enable_port53: bool = False
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    block_ads: bool = True  # block ad/tracking/marketing hosts (HaGeZi Pro list)
    canary_domain: str = "example.com"  # always blocked, so anyone can test the install

    # AliasChoices keeps the existing FRAUDSCAN_DATA / FRAUDSCAN_ENV env names
    # working (used by the systemd unit and scripts) while the pyproject table
    # uses the plain field name.
    data_dir: pathlib.Path = Field(
        default=pathlib.Path("/var/lib/fraudscan"),
        validation_alias=AliasChoices("FRAUDSCAN_DATA", "data_dir"),
    )
    secrets_env: pathlib.Path | None = Field(
        default=None,
        validation_alias=AliasChoices("FRAUDSCAN_ENV", "secrets_env"),
    )

    # --- operational tunables ---
    user_agent: str = (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
    )
    body_limit: int = 4_000_000
    favicon_min_bytes: int = 100
    mmap_bytes: int = 64 * 1024 * 1024
    wayback_timeout: int = 8
    crtsh_timeout: int = 10
    net_timeout: int = 25
    dns_port: int = 5353
    doh_port: int = 8053
    daemon_host: str = "127.0.0.1"
    daemon_port: int = 8787
    pending_ttl: int = 30
    block_score: float = 75.0
    ip_allow_days: int = 30
    popular_rank: int = 100_000
    upstream_dns: str = "1.1.1.1"

    @property
    def public_ip_str(self) -> str:
        return str(self.public_ip)

    @property
    def bundle_id(self) -> str:
        """Reverse-DNS id for the Apple profile, e.g. dns.example.com -> com.example.dns."""
        return ".".join(reversed(self.domain.split(".")))

    @property
    def secrets_file(self) -> pathlib.Path:
        """Where optional API keys (VirusTotal, Safe Browsing) load from."""
        return self.secrets_env or (self.data_dir / "secrets.env")

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource, ...]:
        # Priority high -> low: explicit kwargs, environment, then pyproject.toml.
        return (
            init_settings,
            env_settings,
            PyprojectTomlConfigSettingsSource(settings_cls, _PYPROJECT),
        )


settings = Settings()
