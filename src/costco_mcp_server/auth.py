"""Costco authentication via Azure AD B2C token refresh — multi-account support."""

import json
import logging
import os
import re
import tempfile
import time
from pathlib import Path

import jwt
from curl_cffi import requests as curl_requests
from mcp.server.mcpserver.exceptions import ToolError

# Chrome TLS impersonation is required because Costco's Akamai Bot Manager
# drops connections with non-browser JA3/JA4 fingerprints. Python's stdlib
# ssl (used by httpx and requests) gets silently timed out at the edge.
_IMPERSONATE = "chrome131"

logger = logging.getLogger(__name__)

# Azure AD B2C static configuration for Costco
TENANT_ID = "e0714dd4-784d-46d6-a278-3e29553483eb"
POLICY_NAME = "b2c_1a_sso_wcs_signup_signin_201"
TOKEN_ROOT = f"https://signin.costco.com/{TENANT_ID}"
EXPECTED_POLICY_RE = re.compile(
    r"\bExpected Value\s*:\s*(b2c_1a_sso_wcs_signup_signin_[0-9]{3})\b",
    re.IGNORECASE,
)

# Client IDs
MSAL_CLIENT_ID = "a3a5186b-7c89-4b4c-93a8-dd604e930757"  # SPA / my-account app
WCS_CLIENT_ID = "4900eb1f-0c10-4bd9-99c3-c59e6c1ecebf"  # WebSphere Commerce

# Base directory
BASE_DIR = Path.home() / ".costco-mcp"
ACCOUNTS_DIR = BASE_DIR / "accounts"
CONFIG_FILE = BASE_DIR / "config.json"

# Legacy auth file (single-account)
LEGACY_AUTH_FILE = BASE_DIR / "auth.json"
PRIVATE_DIR_MODE = 0o700
PRIVATE_FILE_MODE = 0o600
AUTH_REQUIRED_MESSAGE = "Costco sign-in required."
WRONG_ACCOUNT_MESSAGE = "This refresh token belongs to a different Costco account."

_BROWSER_HEADERS = {
    "Content-Type": "application/x-www-form-urlencoded",
    "Origin": "https://www.costco.com",
    "Referer": "https://www.costco.com/",
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Accept": "*/*",
    "Accept-Language": "en-US,en;q=0.9",
    "sec-fetch-dest": "empty",
    "sec-fetch-mode": "cors",
    "sec-fetch-site": "same-site",
}


def _ensure_private_dir(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, PRIVATE_DIR_MODE)


def _write_private_json(path: Path, data: dict) -> None:
    _ensure_private_dir(BASE_DIR)
    if path.parent != BASE_DIR:
        if path.parent.parent == ACCOUNTS_DIR:
            _ensure_private_dir(ACCOUNTS_DIR)
        _ensure_private_dir(path.parent)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        temporary_path = Path(handle.name)
        try:
            json.dump(data, handle, indent=2)
            handle.flush()
            os.chmod(temporary_path, PRIVATE_FILE_MODE)
            temporary_path.replace(path)
        finally:
            temporary_path.unlink(missing_ok=True)


def _load_config() -> dict:
    if CONFIG_FILE.exists():
        try:
            return json.loads(CONFIG_FILE.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    return {}


def _save_config(config: dict) -> None:
    _write_private_json(CONFIG_FILE, config)


def _account_auth_file(account: str) -> Path:
    return ACCOUNTS_DIR / account / "auth.json"


def _load_account_auth(account: str) -> dict | None:
    path = _account_auth_file(account)
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        return None


def _save_account_auth(account: str, data: dict) -> None:
    _write_private_json(_account_auth_file(account), data)


def _is_token_expired(id_token: str, buffer_seconds: int = 120) -> bool:
    try:
        payload = jwt.decode(id_token, options={"verify_signature": False})
        exp = payload.get("exp", 0)
        return time.time() >= (exp - buffer_seconds)
    except jwt.DecodeError:
        return True


def _expected_policy(response: curl_requests.Response) -> str | None:
    if response.status_code != 400:
        return None
    try:
        description = response.json()["error_description"]
    except (KeyError, TypeError, ValueError):
        return None
    if not isinstance(description, str) or not description.startswith("AADB2C90088:"):
        return None
    match = EXPECTED_POLICY_RE.search(description)
    return match.group(1).lower() if match else None


def _refresh_tokens(refresh_token: str) -> dict:
    data = {
        "client_id": MSAL_CLIENT_ID,
        "scope": "openid profile offline_access",
        "grant_type": "refresh_token",
        "refresh_token": refresh_token,
    }

    def post(policy: str) -> curl_requests.Response:
        return curl_requests.post(
            f"{TOKEN_ROOT}/{policy}/oauth2/v2.0/token",
            data=data,
            headers=_BROWSER_HEADERS,
            impersonate=_IMPERSONATE,
            timeout=30,
        )

    response = post(POLICY_NAME)
    expected = _expected_policy(response)
    if expected and expected != POLICY_NAME:
        logger.info("Costco sign-in policy changed to %s", expected)
        response = post(expected)
    if response.status_code in (400, 401):
        try:
            error = response.json()
        except ValueError:
            error = {}
        if isinstance(error, dict) and error.get("error") in ("invalid_grant", "interaction_required", "login_required"):
            if not str(error.get("error_description", "")).startswith("AADB2C90088:"):
                raise ToolError(AUTH_REQUIRED_MESSAGE)
    response.raise_for_status()
    return response.json()


def _migrate_legacy() -> None:
    """Migrate single-account auth.json to the multi-account structure."""
    if not LEGACY_AUTH_FILE.exists():
        return
    config = _load_config()
    if config.get("accounts"):
        return  # already migrated

    try:
        legacy = json.loads(LEGACY_AUTH_FILE.read_text())
    except (json.JSONDecodeError, OSError):
        return

    # Try to get the email from the token to name the account
    account_name = "default"
    id_token = legacy.get("id_token")
    if id_token:
        try:
            payload = jwt.decode(id_token, options={"verify_signature": False})
            email = payload.get("email", "")
            if email:
                account_name = email.split("@")[0]
        except jwt.DecodeError:
            pass

    _save_account_auth(account_name, legacy)
    config["accounts"] = [account_name]
    config["default"] = account_name
    _save_config(config)
    LEGACY_AUTH_FILE.rename(LEGACY_AUTH_FILE.with_suffix(".json.migrated"))
    logger.info("Migrated legacy auth to account '%s'", account_name)


def list_accounts() -> list[str]:
    """Return list of configured account names."""
    _migrate_legacy()
    config = _load_config()
    return config.get("accounts", [])


def get_default_account() -> str | None:
    """Return the default account name."""
    _migrate_legacy()
    config = _load_config()
    return config.get("default")


def resolve_account_name(account: str | None) -> str:
    """Find the stored alias without regard to case, or lowercase a new alias."""
    _migrate_legacy()
    config = _load_config()
    requested = ((account or "").strip() or config.get("default") or "default").strip().casefold()
    matches = [name for name in config.get("accounts", []) if name.strip().casefold() == requested]
    if len(matches) > 1:
        raise ValueError("Multiple stored Costco accounts differ only by capitalization.")
    return matches[0] if matches else requested


class CostcoAuth:
    """Manages Costco authentication tokens for a specific account."""

    def __init__(self, account: str | None = None) -> None:
        self._account = resolve_account_name(account)
        self._id_token: str | None = None
        self._refresh_token: str | None = None
        self._refresh_token_saved_at: float | None = None
        self._auth_mtime: int | None = None
        self._load_from_disk()

    @property
    def account(self) -> str:
        return self._account

    def _load_from_disk(self) -> None:
        path = _account_auth_file(self._account)
        self._auth_mtime = path.stat().st_mtime_ns if path.exists() else None
        auth = _load_account_auth(self._account) or {}
        self._id_token = auth.get("id_token")
        self._refresh_token = auth.get("refresh_token")
        self._refresh_token_saved_at = auth.get("refresh_token_saved_at")

    def _reload_if_changed(self) -> None:
        path = _account_auth_file(self._account)
        current_mtime = path.stat().st_mtime_ns if path.exists() else None
        if current_mtime != self._auth_mtime:
            self._load_from_disk()

    @property
    def is_authenticated(self) -> bool:
        self._reload_if_changed()
        return bool(self._refresh_token)

    def get_bearer_token(self) -> str:
        self._reload_if_changed()
        if not self._refresh_token:
            raise ToolError(AUTH_REQUIRED_MESSAGE)

        if self._id_token and not _is_token_expired(self._id_token):
            return self._id_token

        logger.info("Token expired for '%s', refreshing...", self._account)
        result = _refresh_tokens(self._refresh_token)

        self._id_token = result["id_token"]
        replacement = result.get("refresh_token")
        if replacement and replacement != self._refresh_token:
            self._refresh_token = replacement
            self._refresh_token_saved_at = time.time()
        self._persist_tokens()
        logger.info("Tokens refreshed for '%s'", self._account)
        return self._id_token

    def _persist_tokens(self) -> None:
        _save_account_auth(self._account, {
            "id_token": self._id_token,
            "refresh_token": self._refresh_token,
            "refresh_token_saved_at": self._refresh_token_saved_at,
        })
        self._auth_mtime = _account_auth_file(self._account).stat().st_mtime_ns

    def save_refresh_token(self, refresh_token: str, validate: bool = False) -> None:
        tokens = _refresh_tokens(refresh_token) if validate else {}
        id_token = tokens["id_token"] if validate else None
        if validate and self._id_token:
            current_email = _token_email(self._id_token)
            new_email = _token_email(id_token)
            if current_email and new_email and current_email != new_email:
                raise ToolError(WRONG_ACCOUNT_MESSAGE)
        replacement = tokens.get("refresh_token") or refresh_token
        if replacement != self._refresh_token or self._refresh_token_saved_at is None:
            self._refresh_token_saved_at = time.time()
        self._refresh_token = replacement
        self._id_token = id_token
        self._persist_tokens()

        # Register account in config
        config = _load_config()
        accounts = config.get("accounts", [])
        if self._account not in accounts:
            accounts.append(self._account)
            config["accounts"] = accounts
        if not config.get("default"):
            config["default"] = self._account
        _save_config(config)
        logger.info("Refresh token saved for '%s'", self._account)

    def check_status(self) -> dict:
        info: dict = {
            "account": self._account,
            "auth_file": str(_account_auth_file(self._account)),
            "has_refresh_token": self.is_authenticated,
            "refresh_token_saved_at": self._refresh_token_saved_at,
        }
        if self._id_token:
            try:
                payload = jwt.decode(self._id_token, options={"verify_signature": False})
                info["email"] = payload.get("email")
                info["token_expires"] = payload.get("exp")
                info["token_expired"] = _is_token_expired(self._id_token, buffer_seconds=0)
            except jwt.DecodeError:
                info["token_valid"] = False
        return info


def _token_email(id_token: str) -> str | None:
    try:
        email = jwt.decode(id_token, options={"verify_signature": False}).get("email")
    except jwt.DecodeError:
        return None
    return email.casefold() if isinstance(email, str) else None
