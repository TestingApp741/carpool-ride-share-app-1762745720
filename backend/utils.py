import os
import re
import logging
import hashlib
import hmac
import base64
import secrets
from typing import Optional, Any, Dict
from datetime import datetime, timedelta

logger = logging.getLogger(__name__)


class EnvConfig:
    """
    Singleton class to cache environment variables for efficient access.
    """
    _cache: Dict[str, Optional[str]] = {}

    @classmethod
    def get(cls, key: str, default: Optional[str] = None) -> Optional[str]:
        if key not in cls._cache:
            cls._cache[key] = os.getenv(key, default)
        return cls._cache[key]


def validate_email(email: str) -> bool:
    """
    Validates an email address using a regex pattern.
    Returns True if valid, False otherwise.
    """
    if not isinstance(email, str):
        logger.debug("Email validation failed: input is not a string")
        return False
    email = email.strip()
    # RFC 5322 simplified regex for email validation
    pattern = re.compile(
        r"(^[a-zA-Z0-9.!#$%&'*+/=?^_`{|}~-]+"
        r"@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*$)"
    )
    is_valid = bool(pattern.match(email))
    if not is_valid:
        logger.debug(f"Email validation failed for: {email}")
    return is_valid


def validate_password(password: str, min_length: int = 8, max_length: int = 128) -> bool:
    """
    Validates password strength.
    Criteria:
    - Length between min_length and max_length
    - Contains uppercase, lowercase, digit, and special character
    Returns True if valid, False otherwise.
    """
    if not isinstance(password, str):
        logger.debug("Password validation failed: input is not a string")
        return False
    if not (min_length <= len(password) <= max_length):
        logger.debug(f"Password validation failed: length {len(password)} not in range {min_length}-{max_length}")
        return False
    # Check for required character classes
    if not re.search(r"[A-Z]", password):
        logger.debug("Password validation failed: missing uppercase letter")
        return False
    if not re.search(r"[a-z]", password):
        logger.debug("Password validation failed: missing lowercase letter")
        return False
    if not re.search(r"\d", password):
        logger.debug("Password validation failed: missing digit")
        return False
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>_\-+=~`]", password):
        logger.debug("Password validation failed: missing special character")
        return False
    return True


def hash_password(password: str, salt: Optional[bytes] = None) -> Dict[str, Any]:
    """
    Hashes a password using PBKDF2-HMAC-SHA256.
    Returns a dict with 'salt' and 'hash' keys, both base64-encoded strings.
    If salt is not provided, generates a new 16-byte salt.
    """
    if not isinstance(password, str) or not password:
        raise ValueError("Password must be a non-empty string")
    if salt is None:
        salt = secrets.token_bytes(16)
    elif not isinstance(salt, bytes):
        raise TypeError("Salt must be bytes")
    password_bytes = password.encode('utf-8')
    dk = hashlib.pbkdf2_hmac('sha256', password_bytes, salt, 100_000)
    salt_b64 = base64.b64encode(salt).decode('utf-8')
    hash_b64 = base64.b64encode(dk).decode('utf-8')
    return {'salt': salt_b64, 'hash': hash_b64}


def verify_password(password: str, salt_b64: str, hash_b64: str) -> bool:
    """
    Verifies a password against the given base64-encoded salt and hash.
    Returns True if the password matches, False otherwise.
    """
    if not all(isinstance(x, str) and x for x in (password, salt_b64, hash_b64)):
        logger.debug("Password verification failed: invalid input types or empty strings")
        return False
    try:
        salt = base64.b64decode(salt_b64)
        expected_hash = base64.b64decode(hash_b64)
    except (base64.binascii.Error, ValueError) as e:
        logger.debug(f"Password verification failed: base64 decoding error {e}")
        return False
    password_bytes = password.encode('utf-8')
    computed_hash = hashlib.pbkdf2_hmac('sha256', password_bytes, salt, 100_000)
    is_valid = hmac.compare_digest(computed_hash, expected_hash)
    if not is_valid:
        logger.debug("Password verification failed: hash mismatch")
    return is_valid


def generate_secure_token(length: int = 32) -> str:
    """
    Generates a cryptographically secure random token.
    Default length is 32 bytes, returned as a URL-safe base64 string.
    """
    if length <= 0:
        raise ValueError("Token length must be positive")
    token_bytes = secrets.token_bytes(length)
    token = base64.urlsafe_b64encode(token_bytes).rstrip(b'=').decode('utf-8')
    return token


def get_env_variable(key: str, default: Optional[str] = None, required: bool = False) -> Optional[str]:
    """
    Retrieves an environment variable value.
    If required is True and the variable is missing or empty, raises EnvironmentError.
    Caches the value for subsequent calls.
    """
    value = EnvConfig.get(key, default)
    if required and (value is None or value.strip() == ''):
        error_msg = f"Required environment variable '{key}' is missing or empty."
        logger.error(error_msg)
        raise EnvironmentError(error_msg)
    return value


def parse_bool_env(key: str, default: bool = False) -> bool:
    """
    Parses an environment variable as a boolean.
    Accepts 'true', '1', 'yes' (case-insensitive) as True.
    Returns default if variable is not set or unrecognized.
    """
    val = get_env_variable(key)
    if val is None:
        return default
    val_lower = val.strip().lower()
    if val_lower in ('true', '1', 'yes'):
        return True
    if val_lower in ('false', '0', 'no'):
        return False
    logger.debug(f"Environment variable '{key}' has unrecognized boolean value '{val}', returning default {default}")
    return default


def validate_iso8601_datetime(dt_str: str) -> bool:
    """
    Validates if a string is a valid ISO 8601 datetime.
    Returns True if valid, False otherwise.
    """
    if not isinstance(dt_str, str):
        logger.debug("Datetime validation failed: input is not a string")
        return False
    try:
        datetime.fromisoformat(dt_str)
        return True
    except ValueError:
        logger.debug(f"Datetime validation failed for string: {dt_str}")
        return False


def safe_cast(val: Any, to_type: type, default: Any = None) -> Any:
    """
    Attempts to cast val to to_type.
    Returns default if casting fails.
    """
    try:
        return to_type(val)
    except (ValueError, TypeError):
        logger.debug(f"Failed to cast value '{val}' to {to_type}, returning default '{default}'")
        return default


def validate_phone_number(phone: str) -> bool:
    """
    Validates international phone numbers using E.164 format.
    Returns True if valid, False otherwise.
    """
    if not isinstance(phone, str):
        logger.debug("Phone number validation failed: input is not a string")
        return False
    phone = phone.strip()
    # E.164 format: + followed by 10 to 15 digits
    pattern = re.compile(r"^\+[1-9]\d{9,14}$")
    is_valid = bool(pattern.match(phone))
    if not is_valid:
        logger.debug(f"Phone number validation failed for: {phone}")
    return is_valid


def validate_url(url: str) -> bool:
    """
    Validates a URL using a regex pattern.
    Returns True if valid, False otherwise.
    """
    if not isinstance(url, str):
        logger.debug("URL validation failed: input is not a string")
        return False
    url = url.strip()
    pattern = re.compile(
        r'^(https?://)'  # http:// or https://
        r'(([A-Za-z0-9-]+\.)+[A-Za-z]{2,6})'  # domain
        r'(:\d+)?'  # optional port
        r'(/[\w\-./?%&=]*)?$'  # path and query string
    )
    is_valid = bool(pattern.match(url))
    if not is_valid:
        logger.debug(f"URL validation failed for: {url}")
    return is_valid


def get_openai_api_key() -> str:
    """
    Retrieves the OpenAI API key from environment variables.
    Raises EnvironmentError if not set.
    """
    return get_env_variable("OPENAI_API_KEY", required=True)