# -*- coding: utf-8 -*-
"""
Revs Vault Studio v1.0.0 — Cryptography, Storage, TOTP, Generator & Audit Engine
- Key Derivation : Argon2id (time_cost=3, memory_cost=65536 [64 MiB], parallelism=2, hash_len=32, 16-byte random salt)
- Encryption     : AES-256-GCM (fresh 12-byte random nonce per save, magic + header bound as AAD)
- File Format    : RVLT1 + uint32(header_len) + JSON header + ciphertext + 16-byte GCM tag
- Atomic Storage : temp -> flush + fsync -> os.replace() + rotating encrypted backups (latest 5)
- TOTP           : Pure Python RFC 6238 (hmac + hashlib)
- Generator      : CSPRNG (secrets) password & passphrase generator
"""

import os
import re
import json
import math
import time
import hmac
import base64
import struct
import hashlib
import secrets
import urllib.parse
from datetime import datetime, timezone
from collections import defaultdict

from argon2.low_level import hash_secret_raw, Type as Argon2Type
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

MAGIC = b"RVLT1"
FORMAT_VERSION = 1
SALT_LEN = 16
NONCE_LEN = 12
BACKUP_RETENTION = 5

DEFAULT_KDF_PARAMS = {
    "time_cost": 3,
    "memory_cost": 65536,  # 64 MiB
    "parallelism": 2,
    "hash_len": 32,
}

# Optional fast KDF override strictly for automated test suites
TEST_KDF_PARAMS = {
    "time_cost": 1,
    "memory_cost": 8192,
    "parallelism": 1,
    "hash_len": 32,
}

AMBIGUOUS_CHARS = set("0O1lI|`'\"")
LOWERCASE_CHARS = "abcdefghijklmnopqrstuvwxyz"
UPPERCASE_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
DIGIT_CHARS = "0123456789"
SYMBOL_CHARS = "!@#$%^&*()-_=+[]{};:,.?/"

COMMON_WEAK_PASSWORDS = {
    "password", "123456", "12345678", "123456789", "1234567890", "qwerty",
    "abc123", "password1", "111111", "123123", "admin", "letmein", "welcome",
    "monkey", "dragon", "master", "iloveyou", "trustno1", "sunshine", "princess",
    "football", "baseball", "shadow", "superman", "qwerty123", "passw0rd",
    "000000", "654321", "qwertyuiop", "asdfghjkl", "zxcvbnm", "parola", "sifre",
    "sifre123", "123456a", "test1234", "changeme", "default", "secret",
}

# 256 clean, memorable, unambiguous English words for cryptographic passphrases (8 bits/word)
PASSPHRASE_WORDLIST = [
    "anchor", "arctic", "arrow", "aspen", "atlas", "aurora", "autumn", "badge",
    "bamboo", "banner", "beacon", "berry", "bison", "blade", "blizzard", "blossom",
    "boulder", "breeze", "bridge", "bronze", "brook", "cactus", "canyon", "carbon",
    "cascade", "castle", "cedar", "celestial", "chalk", "chrono", "cinder", "cipher",
    "citadel", "cobalt", "comet", "compass", "condor", "copper", "coral", "cosmos",
    "crater", "crimson", "crystal", "cyclone", "dagger", "dawn", "delta", "desert",
    "diamond", "dolphin", "dragon", "drift", "dune", "eclipse", "ember", "emerald",
    "enigma", "equinox", "falcon", "feather", "fern", "fjord", "flame", "flint",
    "forest", "fortress", "fossil", "frost", "galaxy", "garnet", "geyser", "glacier",
    "granite", "griffin", "grove", "harbor", "harvest", "hawk", "hazel", "helium",
    "horizon", "hunter", "hydra", "iceberg", "indigo", "island", "ivory", "jade",
    "jaguar", "jasper", "jetstream", "journey", "juniper", "kayak", "kestrel", "keystone",
    "kingdom", "knight", "lagoon", "lantern", "laurel", "legend", "leopard", "lichen",
    "lightning", "lotus", "lunar", "lynx", "magnet", "mammoth", "maple", "marble",
    "meadow", "mercury", "meteor", "mirage", "monarch", "monolith", "monsoon", "mosaic",
    "mountain", "nebula", "nectar", "neutron", "nimbus", "nomad", "north", "nova",
    "oak", "oasis", "obsidian", "ocean", "olive", "omega", "onyx", "opal",
    "orbit", "orchid", "orion", "osprey", "otter", "paladin", "panther", "paradox",
    "pebble", "pegasus", "pelican", "pendulum", "phantom", "phoenix", "pioneer", "planet",
    "plasma", "plateau", "polar", "prism", "pulsar", "puma", "pyramid", "python",
    "quartz", "quasar", "quest", "quiver", "radium", "rain", "ranger", "raven",
    "reactor", "redwood", "reef", "relic", "ridge", "river", "rocket", "ruby",
    "saber", "saffron", "sahara", "sapphire", "saturn", "scarab", "scepter", "scorpion",
    "sentinel", "sequoia", "shadow", "shield", "sierra", "signal", "silver", "sirius",
    "skyline", "slate", "solar", "solstice", "sonic", "spark", "specter", "sphinx",
    "spiral", "spruce", "starlight", "stealth", "stellar", "stone", "storm", "stratos",
    "summit", "sunrise", "sunset", "sylvan", "talon", "tempest", "terra", "thistle",
    "thunder", "tiger", "timber", "titan", "topaz", "tornado", "torrent", "totem",
    "trident", "tundra", "turbine", "twilight", "typhoon", "umbra", "valkyrie", "valley",
    "vanguard", "vapor", "vector", "velvet", "vertex", "vortex", "voyager", "vulcan",
    "warden", "wave", "whisper", "wildfire", "willow", "winter", "wolf", "zenith",
]


class VaultError(Exception):
    """Base exception for Revs Vault operations."""


class VaultFormatError(VaultError):
    """Raised when a vault file has an invalid magic header or corrupt metadata."""


class VaultIntegrityError(VaultError):
    """Raised when decryption or GCM authentication fails (wrong password or tampered data)."""


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def zero_bytearray(buf) -> None:
    """Securely zero out a mutable bytearray in memory."""
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0


def normalize_kdf_params(kdf_params=None) -> dict:
    params = dict(DEFAULT_KDF_PARAMS)
    if isinstance(kdf_params, dict):
        for k in ("time_cost", "memory_cost", "parallelism", "hash_len"):
            if k in kdf_params and kdf_params[k] is not None:
                val = int(kdf_params[k])
                if val <= 0:
                    raise VaultFormatError(f"Invalid KDF parameter {k}: {val}")
                params[k] = val
    if params["hash_len"] != 32:
        raise VaultFormatError("AES-256 requires hash_len=32")
    return params


def derive_key(master_password: str, salt: bytes, kdf_params=None) -> bytearray:
    """Derive a 32-byte AES-256 key using Argon2id and return it as a mutable bytearray."""
    if not isinstance(master_password, str) or not master_password:
        raise VaultError("Master password must be a non-empty string.")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) < 8:
        raise VaultFormatError("Salt must be at least 8 bytes.")

    params = normalize_kdf_params(kdf_params)
    pw_buf = bytearray(master_password.encode("utf-8"))
    try:
        raw_key = hash_secret_raw(
            secret=bytes(pw_buf),
            salt=bytes(salt),
            time_cost=params["time_cost"],
            memory_cost=params["memory_cost"],
            parallelism=params["parallelism"],
            hash_len=params["hash_len"],
            type=Argon2Type.ID,
        )
        return bytearray(raw_key)
    finally:
        zero_bytearray(pw_buf)


def create_empty_vault_payload() -> dict:
    ts = now_iso()
    return {
        "schema_version": 1,
        "created_at": ts,
        "updated_at": ts,
        "entries": [],
    }


def encrypt_vault_bytes(payload: dict, key, salt: bytes, kdf_params=None) -> bytes:
    """
    Encrypt vault dictionary using AES-256-GCM.
    Format: MAGIC (5B) + header_len (4B big-endian) + header_json + ciphertext_with_16B_tag
    AAD = MAGIC + header_len + header_json (binds format version, KDF params, salt, nonce).
    """
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise VaultError("Encryption key must be 32 bytes.")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) != SALT_LEN:
        raise VaultFormatError(f"Salt must be {SALT_LEN} bytes.")

    params = normalize_kdf_params(kdf_params)
    nonce = os.urandom(NONCE_LEN)

    header = {
        "v": FORMAT_VERSION,
        "kdf": "argon2id",
        "time_cost": params["time_cost"],
        "memory_cost": params["memory_cost"],
        "parallelism": params["parallelism"],
        "hash_len": params["hash_len"],
        "salt": base64.b64encode(bytes(salt)).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
    }
    header_bytes = json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    header_len_bytes = struct.pack(">I", len(header_bytes))
    aad = MAGIC + header_len_bytes + header_bytes

    plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    aesgcm = AESGCM(bytes(key))
    ciphertext_and_tag = aesgcm.encrypt(nonce, plaintext, aad)
    return aad + ciphertext_and_tag


def parse_vault_header(raw: bytes):
    """Parse and validate RVLT1 binary header. Returns (header_dict, aad_bytes, ciphertext_and_tag)."""
    if not isinstance(raw, (bytes, bytearray)):
        raise VaultFormatError("Vault data must be bytes.")
    raw = bytes(raw)
    min_len = len(MAGIC) + 4 + 2 + 16
    if len(raw) < min_len:
        raise VaultFormatError("Vault file is too short or truncated.")
    if raw[: len(MAGIC)] != MAGIC:
        raise VaultFormatError("Invalid vault magic header (expected RVLT1).")

    header_len = struct.unpack(">I", raw[len(MAGIC) : len(MAGIC) + 4])[0]
    header_start = len(MAGIC) + 4
    header_end = header_start + header_len
    if header_len == 0 or header_len > 65536 or header_end + 16 > len(raw):
        raise VaultFormatError("Corrupt vault header length.")

    header_bytes = raw[header_start:header_end]
    aad = raw[:header_end]
    ciphertext = raw[header_end:]

    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except Exception as exc:
        raise VaultFormatError(f"Malformed vault JSON header: {exc}") from exc

    if not isinstance(header, dict):
        raise VaultFormatError("Vault header must be a JSON object.")
    if header.get("v") != FORMAT_VERSION:
        raise VaultFormatError(f"Unsupported vault format version: {header.get('v')}")
    if header.get("kdf") != "argon2id":
        raise VaultFormatError(f"Unsupported KDF: {header.get('kdf')}")

    try:
        salt = base64.b64decode(header["salt"], validate=True)
        nonce = base64.b64decode(header["nonce"], validate=True)
    except Exception as exc:
        raise VaultFormatError(f"Invalid salt or nonce encoding: {exc}") from exc

    if len(salt) != SALT_LEN or len(nonce) != NONCE_LEN:
        raise VaultFormatError("Invalid salt or nonce byte length.")

    kdf_params = normalize_kdf_params(header)
    parsed = {
        "version": FORMAT_VERSION,
        "kdf": "argon2id",
        "kdf_params": kdf_params,
        "salt": salt,
        "nonce": nonce,
        "raw_header": header,
    }
    return parsed, aad, ciphertext


def decrypt_vault_bytes_with_key(raw: bytes, key) -> dict:
    """Decrypt raw RVLT1 bytes with an already-derived 32-byte key."""
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise VaultError("Decryption key must be 32 bytes.")
    parsed, aad, ciphertext = parse_vault_header(raw)
    aesgcm = AESGCM(bytes(key))
    try:
        plaintext = aesgcm.decrypt(parsed["nonce"], ciphertext, aad)
    except InvalidTag as exc:
        raise VaultIntegrityError("Vault integrity check failed or incorrect master password.") from exc
    except Exception as exc:
        raise VaultIntegrityError(f"Vault decryption error: {exc}") from exc

    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except Exception as exc:
        raise VaultIntegrityError(f"Decrypted vault payload is not valid JSON: {exc}") from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("entries"), list):
        raise VaultIntegrityError("Vault payload structure is invalid.")
    return payload


def decrypt_vault_bytes(raw: bytes, master_password: str):
    """
    Decrypt raw RVLT1 bytes using master_password.
    Returns (payload_dict, key_bytearray, salt_bytes, kdf_params).
    """
    parsed, aad, ciphertext = parse_vault_header(raw)
    key = derive_key(master_password, parsed["salt"], parsed["kdf_params"])
    try:
        aesgcm = AESGCM(bytes(key))
        plaintext = aesgcm.decrypt(parsed["nonce"], ciphertext, aad)
        payload = json.loads(plaintext.decode("utf-8"))
        if not isinstance(payload, dict) or not isinstance(payload.get("entries"), list):
            raise VaultIntegrityError("Vault payload structure is invalid.")
        return payload, key, parsed["salt"], parsed["kdf_params"]
    except VaultIntegrityError:
        zero_bytearray(key)
        raise
    except InvalidTag as exc:
        zero_bytearray(key)
        raise VaultIntegrityError("Vault integrity check failed or incorrect master password.") from exc
    except Exception as exc:
        zero_bytearray(key)
        raise VaultIntegrityError(f"Vault decryption error: {exc}") from exc


def atomic_write_bytes(path: str, data: bytes) -> None:
    """Write bytes atomically via temp file -> flush + fsync -> os.replace."""
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp_path = os.path.join(
        parent,
        f".{os.path.basename(abs_path)}.{os.getpid()}.{secrets.token_hex(6)}.tmp",
    )
    try:
        with open(tmp_path, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, abs_path)
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass
        raise


def get_backup_dir(vault_path: str) -> str:
    return os.path.join(os.path.dirname(os.path.abspath(vault_path)), "backups")


def rotate_encrypted_backup(vault_path: str, max_backups: int = BACKUP_RETENTION):
    """
    Save an encrypted backup copy of the existing vault file under <vault_dir>/backups/
    and prune older backups beyond max_backups (default 5).
    """
    abs_path = os.path.abspath(vault_path)
    if not os.path.isfile(abs_path):
        return None

    with open(abs_path, "rb") as f:
        existing_bytes = f.read()
    if not existing_bytes:
        return None

    bdir = get_backup_dir(abs_path)
    os.makedirs(bdir, exist_ok=True)
    stem = os.path.splitext(os.path.basename(abs_path))[0]
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    backup_name = f"{stem}_{stamp}_{secrets.token_hex(2)}.rvlt"
    backup_path = os.path.join(bdir, backup_name)
    atomic_write_bytes(backup_path, existing_bytes)

    # Rotate: keep latest max_backups matching this vault stem
    prefix = f"{stem}_"
    candidates = []
    for entry in os.listdir(bdir):
        if entry.startswith(prefix) and entry.lower().endswith(".rvlt"):
            full = os.path.join(bdir, entry)
            if os.path.isfile(full):
                try:
                    mtime = os.path.getmtime(full)
                except OSError:
                    mtime = 0.0
                candidates.append((mtime, entry, full))
    candidates.sort(key=lambda item: (item[0], item[1]), reverse=True)
    for _, _, old_path in candidates[max_backups:]:
        try:
            os.remove(old_path)
        except OSError:
            pass

    return backup_path


def save_vault_file(
    vault_path: str,
    payload: dict,
    key,
    salt: bytes,
    kdf_params=None,
    create_backup: bool = True,
    max_backups: int = BACKUP_RETENTION,
):
    """Encrypt and atomically save vault file, rotating encrypted backup if file existed."""
    abs_path = os.path.abspath(vault_path)
    backup_path = None
    if create_backup and os.path.isfile(abs_path):
        backup_path = rotate_encrypted_backup(abs_path, max_backups=max_backups)

    payload["updated_at"] = now_iso()
    encrypted = encrypt_vault_bytes(payload, key, salt, kdf_params=kdf_params)
    atomic_write_bytes(abs_path, encrypted)
    return {
        "vault_path": abs_path,
        "backup_path": backup_path,
        "bytes_written": len(encrypted),
    }


def load_vault_file(vault_path: str, master_password: str):
    """Read and decrypt vault file from disk."""
    abs_path = os.path.abspath(vault_path)
    if not os.path.isfile(abs_path):
        raise FileNotFoundError(f"Vault file not found: {abs_path}")
    with open(abs_path, "rb") as f:
        raw = f.read()
    return decrypt_vault_bytes(raw, master_password)


def verify_vault_file_with_key(vault_path: str, key) -> bool:
    """Read vault file from disk and verify AES-256-GCM integrity with the given key."""
    abs_path = os.path.abspath(vault_path)
    if not os.path.isfile(abs_path):
        return False
    with open(abs_path, "rb") as f:
        raw = f.read()
    decrypt_vault_bytes_with_key(raw, key)
    return True


def create_new_vault_file(vault_path: str, master_password: str, kdf_params=None):
    """Create and save a brand-new encrypted vault at vault_path."""
    params = normalize_kdf_params(kdf_params)
    salt = os.urandom(SALT_LEN)
    key = derive_key(master_password, salt, params)
    payload = create_empty_vault_payload()
    try:
        save_vault_file(vault_path, payload, key, salt, params, create_backup=False)
        return payload, key, salt, params
    except Exception:
        zero_bytearray(key)
        raise


def reencrypt_vault_with_new_password(
    vault_path: str,
    payload: dict,
    new_master_password: str,
    kdf_params=None,
):
    """Generate a new random 16-byte salt, derive new key, and re-encrypt the vault atomically."""
    params = normalize_kdf_params(kdf_params)
    new_salt = os.urandom(SALT_LEN)
    new_key = derive_key(new_master_password, new_salt, params)
    try:
        save_vault_file(vault_path, payload, new_key, new_salt, params, create_backup=True)
        return new_key, new_salt, params
    except Exception:
        zero_bytearray(new_key)
        raise


# =============================================================================
# RFC 6238 TOTP (Pure Python hmac + hashlib)
# =============================================================================

def parse_totp_secret(secret_or_uri: str) -> dict:
    """
    Parse either a raw Base32 secret or an otpauth://totp/... URI.
    Returns {"secret": clean_b32, "digits": int, "period": int, "algorithm": "SHA1"|"SHA256"|"SHA512"}.
    """
    raw = str(secret_or_uri or "").strip()
    digits = 6
    period = 30
    algorithm = "SHA1"

    if raw.lower().startswith("otpauth://"):
        parsed = urllib.parse.urlparse(raw)
        qs = urllib.parse.parse_qs(parsed.query)
        raw = (qs.get("secret", [""])[0] or "").strip()
        if "digits" in qs:
            try:
                digits = int(qs["digits"][0])
            except ValueError:
                digits = 6
        if "period" in qs:
            try:
                period = int(qs["period"][0])
            except ValueError:
                period = 30
        if "algorithm" in qs:
            alg = str(qs["algorithm"][0]).upper()
            if alg in ("SHA1", "SHA256", "SHA512"):
                algorithm = alg

    cleaned = re.sub(r"[\s\-]+", "", raw).upper()
    if not cleaned:
        raise ValueError("TOTP secret is empty.")
    if digits not in (6, 7, 8):
        digits = 6
    if period <= 0 or period > 300:
        period = 30

    pad_len = (-len(cleaned)) % 8
    padded = cleaned + ("=" * pad_len)
    try:
        key_bytes = base64.b32decode(padded, casefold=True)
    except Exception as exc:
        raise ValueError(f"Invalid Base32 TOTP secret: {exc}") from exc
    if not key_bytes:
        raise ValueError("Decoded TOTP secret is empty.")

    return {
        "secret": cleaned,
        "key_bytes": key_bytes,
        "digits": digits,
        "period": period,
        "algorithm": algorithm,
    }


def validate_totp_secret(secret_or_uri: str) -> bool:
    if not str(secret_or_uri or "").strip():
        return True
    try:
        parse_totp_secret(secret_or_uri)
        return True
    except ValueError:
        return False


def generate_totp(
    secret_or_uri: str,
    for_time=None,
    period: int = None,
    digits: int = None,
    algorithm: str = None,
) -> dict:
    """
    Generate RFC 6238 TOTP code.
    Returns {"code": "123456", "remaining": int, "period": int, "digits": int}.
    """
    info = parse_totp_secret(secret_or_uri)
    eff_period = int(period) if period is not None else info["period"]
    eff_digits = int(digits) if digits is not None else info["digits"]
    eff_alg = (algorithm or info["algorithm"]).upper()

    digest_map = {
        "SHA1": hashlib.sha1,
        "SHA256": hashlib.sha256,
        "SHA512": hashlib.sha512,
    }
    digest_fn = digest_map.get(eff_alg, hashlib.sha1)

    now_ts = int(time.time()) if for_time is None else int(for_time)
    counter = now_ts // eff_period
    remaining = eff_period - (now_ts % eff_period)

    msg = struct.pack(">Q", counter)
    hm = hmac.new(info["key_bytes"], msg, digest_fn).digest()
    offset = hm[-1] & 0x0F
    binary = (
        ((hm[offset] & 0x7F) << 24)
        | ((hm[offset + 1] & 0xFF) << 16)
        | ((hm[offset + 2] & 0xFF) << 8)
        | (hm[offset + 3] & 0xFF)
    )
    otp_int = binary % (10 ** eff_digits)
    code = str(otp_int).zfill(eff_digits)
    return {
        "code": code,
        "remaining": remaining,
        "period": eff_period,
        "digits": eff_digits,
    }


# =============================================================================
# CSPRNG PASSWORD & PASSPHRASE GENERATOR
# =============================================================================

def _secure_shuffle(items: list) -> None:
    """Fisher-Yates shuffle using secrets.randbelow."""
    for i in range(len(items) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        items[i], items[j] = items[j], items[i]


def generate_password(
    length: int = 20,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False,
) -> dict:
    """Generate a cryptographically secure random password using `secrets`."""
    length = max(8, min(64, int(length)))
    pools = []
    if use_lower:
        pools.append(LOWERCASE_CHARS)
    if use_upper:
        pools.append(UPPERCASE_CHARS)
    if use_digits:
        pools.append(DIGIT_CHARS)
    if use_symbols:
        pools.append(SYMBOL_CHARS)

    if not pools:
        pools = [LOWERCASE_CHARS, UPPERCASE_CHARS, DIGIT_CHARS]

    if exclude_ambiguous:
        filtered = []
        for p in pools:
            fp = "".join(ch for ch in p if ch not in AMBIGUOUS_CHARS)
            if fp:
                filtered.append(fp)
        pools = filtered or ["".join(ch for ch in LOWERCASE_CHARS if ch not in AMBIGUOUS_CHARS)]

    all_chars = "".join(pools)
    chars = [secrets.choice(p) for p in pools[:length]]
    while len(chars) < length:
        chars.append(secrets.choice(all_chars))
    _secure_shuffle(chars)
    pwd = "".join(chars)

    entropy = round(length * math.log2(len(set(all_chars))), 1)
    strength = evaluate_password_strength(pwd)
    return {
        "password": pwd,
        "length": len(pwd),
        "entropy_bits": entropy,
        "strength": strength,
    }


def generate_passphrase(
    word_count: int = 5,
    separator: str = "-",
    capitalize: bool = True,
    include_number: bool = True,
) -> dict:
    """Generate a cryptographically secure random passphrase using `secrets`."""
    word_count = max(3, min(8, int(word_count)))
    sep = str(separator) if separator in ("-", "_", ".", " ", "/") else "-"

    words = [secrets.choice(PASSPHRASE_WORDLIST) for _ in range(word_count)]
    if capitalize:
        words = [w.capitalize() for w in words]
    if include_number:
        num = secrets.randbelow(90) + 10  # 10..99
        idx = secrets.randbelow(len(words))
        words[idx] = f"{words[idx]}{num}"

    phrase = sep.join(words)
    entropy = word_count * math.log2(len(PASSPHRASE_WORDLIST))
    if include_number:
        entropy += math.log2(90 * word_count)
    entropy = round(entropy, 1)
    strength = evaluate_password_strength(phrase)
    return {
        "password": phrase,
        "length": len(phrase),
        "word_count": word_count,
        "entropy_bits": entropy,
        "strength": strength,
    }


# =============================================================================
# PASSWORD STRENGTH & SECURITY AUDIT
# =============================================================================

def evaluate_password_strength(password: str) -> dict:
    """Evaluate password strength (0-100), level, and entropy estimate."""
    pwd = str(password or "")
    if not pwd:
        return {"score": 0, "level": "weak", "entropy_bits": 0.0, "is_weak": True}

    lower_pwd = pwd.lower().strip()
    has_lower = any(c.islower() for c in pwd)
    has_upper = any(c.isupper() for c in pwd)
    has_digit = any(c.isdigit() for c in pwd)
    has_symbol = any(not c.isalnum() for c in pwd)

    pool = 0
    if has_lower:
        pool += 26
    if has_upper:
        pool += 26
    if has_digit:
        pool += 10
    if has_symbol:
        pool += 32
    pool = max(pool, 1)

    entropy = round(len(pwd) * math.log2(pool), 1)
    classes = sum([has_lower, has_upper, has_digit, has_symbol])

    score = 0
    if len(pwd) >= 8:
        score += 20
    if len(pwd) >= 12:
        score += 22
    if len(pwd) >= 16:
        score += 18
    if len(pwd) >= 20:
        score += 8
    score += classes * 8

    # Penalties for common/trivial patterns
    if lower_pwd in COMMON_WEAK_PASSWORDS:
        score = min(score, 15)
    elif len(set(pwd)) <= max(2, len(pwd) // 4):
        score = max(10, score - 35)
    elif re.fullmatch(r"\d+", pwd) or re.fullmatch(r"[a-zA-Z]+", pwd):
        if len(pwd) < 14:
            score = min(score, 42)
    if re.search(r"(0123|1234|2345|3456|4567|5678|6789|abcd|qwer|asdf)", lower_pwd):
        score = max(10, score - 22)

    score = max(0, min(100, int(score)))
    if score < 45 or len(pwd) < 10:
        level = "weak"
    elif score < 68:
        level = "fair"
    elif score < 85:
        level = "good"
    else:
        level = "strong"

    return {
        "score": score,
        "level": level,
        "entropy_bits": entropy,
        "is_weak": level == "weak",
    }


def analyze_vault_health(entries: list) -> dict:
    """
    Analyze vault entries for:
    - Reused passwords (multiple entries sharing identical password)
    - Weak passwords
    - 2FA (TOTP) enabled vs missing coverage
    - Overall vault health score (0-100)
    """
    total = len(entries)
    pw_groups = defaultdict(list)
    weak_entries = []
    totp_enabled = []
    totp_missing = []

    for e in entries:
        eid = e.get("id", "")
        service = e.get("service", "")
        email = e.get("email", "")
        username = e.get("username", "")
        pwd = str(e.get("password") or "")
        totp = str(e.get("totp_secret") or "").strip()

        summary = {
            "id": eid,
            "service": service,
            "email": email,
            "username": username,
            "category": e.get("category", "other"),
        }

        if pwd:
            pw_hash = hashlib.sha256(pwd.encode("utf-8")).hexdigest()
            pw_groups[pw_hash].append(summary)
            st = evaluate_password_strength(pwd)
            if st["is_weak"]:
                weak_item = dict(summary)
                weak_item["score"] = st["score"]
                weak_item["level"] = st["level"]
                weak_entries.append(weak_item)
        else:
            weak_item = dict(summary)
            weak_item["score"] = 0
            weak_item["level"] = "weak"
            weak_entries.append(weak_item)

        if totp and validate_totp_secret(totp):
            totp_enabled.append(summary)
        else:
            totp_missing.append(summary)

    reused_groups = []
    reused_entry_ids = set()
    for pw_hash, items in pw_groups.items():
        if len(items) > 1:
            reused_groups.append({
                "fingerprint": pw_hash[:10],
                "count": len(items),
                "entries": items,
            })
            for item in items:
                reused_entry_ids.add(item["id"])

    if total == 0:
        overall_score = 100
    else:
        weak_ratio = len(weak_entries) / total
        reused_ratio = len(reused_entry_ids) / total
        totp_ratio = len(totp_enabled) / total
        overall_score = int(round(
            100.0 - (weak_ratio * 45.0) - (reused_ratio * 40.0) - ((1.0 - totp_ratio) * 15.0)
        ))
        overall_score = max(0, min(100, overall_score))

    return {
        "total_entries": total,
        "overall_score": overall_score,
        "reused_count": len(reused_entry_ids),
        "reused_groups": reused_groups,
        "weak_count": len(weak_entries),
        "weak_entries": weak_entries,
        "totp_enabled_count": len(totp_enabled),
        "totp_missing_count": len(totp_missing),
        "totp_missing_entries": totp_missing,
    }
