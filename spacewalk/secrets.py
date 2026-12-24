"""Windows Credential Manager secret storage via keyring."""

from __future__ import annotations

import os
from typing import Protocol

import keyring
from keyring.errors import PasswordDeleteError


SERVICE_NAME = "Spacewalk"
GEMINI_API_KEY_NAME = "gemini_api_key"


class SecretBackend(Protocol):
    """Protocol for injectable credential storage backends (real keyring or test stub)."""

    def get_password(self, service_name: str, username: str) -> str | None: ...
    def set_password(self, service_name: str, username: str, password: str) -> None: ...
    def delete_password(self, service_name: str, username: str) -> None: ...


class CredentialStore:
    """Stores and retrieves Spacewalk API keys using Windows Credential Manager."""

    def __init__(
        self,
        service_name: str = SERVICE_NAME,
        backend: SecretBackend | None = None,
    ) -> None:
        self.service_name = service_name
        self._backend: SecretBackend = backend or keyring

    def set_gemini_api_key(self, api_key: str) -> None:
        cleaned = api_key.strip()
        if not cleaned:
            raise ValueError("API key cannot be empty")
        self._backend.set_password(self.service_name, GEMINI_API_KEY_NAME, cleaned)

    def get_gemini_api_key(self, *, allow_env_fallback: bool = False) -> str | None:
        """Read Gemini API key from Windows Credential Manager (never logs the value)."""
        val = self._backend.get_password(self.service_name, GEMINI_API_KEY_NAME)
        if val:
            return val.strip()
        if allow_env_fallback:
            env_val = os.environ.get("GEMINI_API_KEY", "").strip()
            if env_val:
                return env_val
        return None

    def has_gemini_api_key(self) -> bool:
        return bool(self.get_gemini_api_key())

    def delete_gemini_api_key(self) -> None:
        try:
            self._backend.delete_password(self.service_name, GEMINI_API_KEY_NAME)
        except PasswordDeleteError:
            pass
