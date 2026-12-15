# -*- coding: utf-8 -*-
"""
Revs Vault Studio v1.1.0 — Cryptography, RVLT2 Envelope Key Slots, Storage, TOTP, Generator & Audit Engine
- Key Derivation : Argon2id (time_cost=3, memory_cost=65536 [64 MiB], parallelism=2, hash_len=32, 16-byte random salt)
- Envelope (v2)  : Random 256-bit DEK encrypts vault data with AES-256-GCM (fresh 12-byte nonce, AAD-bound header).
                   Header holds multiple key_slots wrapping the DEK:
                     1. password      (required) : Argon2id KEK -> AES-256-GCM wrapped DEK
                     2. recovery_key  (optional) : 160-bit Crockford Base32 CSPRNG key -> Argon2id KEK -> wrapped DEK
                     3. recovery_file (optional) : RVKEY1 (.rkey, 32-byte CSPRNG key) -> HKDF-SHA256 KEK -> wrapped DEK
- Compatibility  : Seamless read of legacy RVLT1 vaults + atomic upgrade to RVLT2 on recovery/hint/password changes.
- Atomic Storage : temp -> flush + fsync -> os.replace() + rotating encrypted backups (latest 5)
- TOTP           : Pure Python RFC 6238 (hmac + hashlib)
- Generator      : CSPRNG (secrets) password & passphrase generator
"""

import os
import re
import copy
import html as _html
import json
import math
import time
import hmac
import uuid
import base64
import struct
import hashlib
import secrets
import urllib.parse
from datetime import datetime, timezone
from collections import defaultdict

from argon2.low_level import hash_secret_raw, Type as Argon2Type
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

MAGIC = b"RVLT1"
MAGIC_V1 = b"RVLT1"
MAGIC_V2 = b"RVLT2"
RKEY_MAGIC = "RVKEY1"

FORMAT_VERSION = 1
FORMAT_VERSION_V1 = 1
FORMAT_VERSION_V2 = 2

SALT_LEN = 16
NONCE_LEN = 12
DEK_LEN = 32
RKEY_SECRET_LEN = 32
RECOVERY_ENTROPY_BYTES = 20  # 160 bits -> 32 Crockford Base32 chars (8 groups of 4)
MAX_HINT_LEN = 120
BACKUP_RETENTION = 5

CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_CROCKFORD_DECODE_MAP = {ch: idx for idx, ch in enumerate(CROCKFORD_ALPHABET)}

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
    """Raised when a vault or recovery file has an invalid magic header or corrupt metadata."""


class VaultIntegrityError(VaultError):
    """Raised when decryption or GCM authentication fails (wrong password/key or tampered data)."""


class VaultKeyMismatchError(VaultError):
    """Raised when a .rkey file belongs to a different vault_id."""


class VaultSlotMissingError(VaultError):
    """Raised when a requested recovery key slot is not configured on the vault."""


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def zero_bytearray(buf) -> None:
    """Securely zero out a mutable bytearray in memory."""
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0


def sanitize_hint(hint) -> str:
    """Sanitize optional plaintext password hint (max 120 chars, single-line)."""
    txt = str(hint or "").replace("\r", " ").replace("\n", " ").strip()
    if len(txt) > MAX_HINT_LEN:
        txt = txt[:MAX_HINT_LEN].strip()
    return txt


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
    """Derive a 32-byte AES-256 key from password using Argon2id."""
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


def _derive_key_from_bytes(secret_bytes: bytes, salt: bytes, kdf_params=None) -> bytearray:
    """Derive a 32-byte KEK from raw secret bytes via Argon2id."""
    if not isinstance(secret_bytes, (bytes, bytearray)) or not secret_bytes:
        raise VaultError("Secret bytes must be non-empty.")
    params = normalize_kdf_params(kdf_params)
    raw_key = hash_secret_raw(
        secret=bytes(secret_bytes),
        salt=bytes(salt),
        time_cost=params["time_cost"],
        memory_cost=params["memory_cost"],
        parallelism=params["parallelism"],
        hash_len=params["hash_len"],
        type=Argon2Type.ID,
    )
    return bytearray(raw_key)


def _derive_kek_hkdf(raw_secret: bytes, salt: bytes, info: bytes) -> bytearray:
    """Derive a 32-byte KEK from a 256-bit random file secret using HKDF-SHA256."""
    if not isinstance(raw_secret, (bytes, bytearray)) or len(raw_secret) != RKEY_SECRET_LEN:
        raise VaultFormatError("Recovery file key must be 32 bytes.")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=bytes(salt),
        info=info,
    )
    return bytearray(hkdf.derive(bytes(raw_secret)))


# =============================================================================
# CROCKFORD BASE32 RECOVERY KEY (160-BIT CSPRNG)
# =============================================================================

def _encode_crockford_base32(data: bytes) -> str:
    """Encode raw bytes into exact Crockford Base32 (20 bytes -> 32 chars = 160 bits)."""
    bits = 0
    val = 0
    out = []
    for byte in data:
        val = (val << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append(CROCKFORD_ALPHABET[(val >> bits) & 0x1F])
    if bits > 0:
        out.append(CROCKFORD_ALPHABET[(val << (5 - bits)) & 0x1F])
    return "".join(out)


def _decode_crockford_base32(code: str) -> bytes:
    """Decode exact 32-char Crockford Base32 string into 20 bytes (160 bits)."""
    if len(code) != 32:
        raise VaultFormatError("Invalid recovery key length.")
    val = 0
    bits = 0
    out = bytearray()
    for ch in code:
        if ch not in _CROCKFORD_DECODE_MAP:
            raise VaultFormatError("Invalid character in recovery key.")
        val = (val << 5) | _CROCKFORD_DECODE_MAP[ch]
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((val >> bits) & 0xFF)
    return bytes(out)


def generate_recovery_key() -> str:
    """
    Generate a 160-bit CSPRNG Recovery Key formatted in Crockford Base32 groups:
    REVS-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX
    """
    raw = secrets.token_bytes(RECOVERY_ENTROPY_BYTES)
    encoded = _encode_crockford_base32(raw)  # 32 chars
    groups = [encoded[i : i + 4] for i in range(0, 32, 4)]
    return "REVS-" + "-".join(groups)


def normalize_recovery_key(raw_key: str) -> bytes:
    """
    Parse user-entered recovery key (case-, space-, hyphen-tolerant, optional REVS prefix,
    Crockford I/L->1, O->0 mapping) and return canonical 20-byte secret.
    """
    cleaned = re.sub(r"[\s\-_]+", "", str(raw_key or "").strip()).upper()
    if cleaned.startswith("REVS"):
        cleaned = cleaned[4:]
    cleaned = cleaned.replace("I", "1").replace("L", "1").replace("O", "0")
    return _decode_crockford_base32(cleaned)


def recovery_key_last4(recovery_key: str) -> str:
    """Return the last 4 Crockford characters of a recovery key (for setup confirmation)."""
    cleaned = re.sub(r"[\s\-_]+", "", str(recovery_key or "").strip()).upper()
    if cleaned.startswith("REVS"):
        cleaned = cleaned[4:]
    return cleaned[-4:] if len(cleaned) >= 4 else ""


# =============================================================================
# RVLT1 (LEGACY) + RVLT2 (ENVELOPE KEY SLOTS) FORMATS
# =============================================================================

def create_empty_vault_payload() -> dict:
    ts = now_iso()
    return {
        "schema_version": 1,
        "created_at": ts,
        "updated_at": ts,
        "entries": [],
    }


def _slot_aad(vault_id: str, slot_name: str) -> bytes:
    return f"RVLT2:{vault_id}:{slot_name}".encode("utf-8")


def _wrap_dek_with_password(dek, master_password: str, vault_id: str, kdf_params=None) -> dict:
    params = normalize_kdf_params(kdf_params)
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    kek = derive_key(master_password, salt, params)
    try:
        wrapped = AESGCM(bytes(kek)).encrypt(nonce, bytes(dek), _slot_aad(vault_id, "password"))
    finally:
        zero_bytearray(kek)
    return {
        "kdf": "argon2id",
        "time_cost": params["time_cost"],
        "memory_cost": params["memory_cost"],
        "parallelism": params["parallelism"],
        "hash_len": params["hash_len"],
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "wrapped_dek": base64.b64encode(wrapped).decode("ascii"),
    }


def _unwrap_dek_with_password(slot: dict, master_password: str, vault_id: str) -> bytearray:
    if not isinstance(slot, dict) or slot.get("kdf") != "argon2id":
        raise VaultFormatError("Invalid password key slot.")
    try:
        salt = base64.b64decode(slot["salt"], validate=True)
        nonce = base64.b64decode(slot["nonce"], validate=True)
        wrapped = base64.b64decode(slot["wrapped_dek"], validate=True)
    except Exception as exc:
        raise VaultFormatError(f"Malformed password slot encoding: {exc}") from exc
    if len(salt) != SALT_LEN or len(nonce) != NONCE_LEN or len(wrapped) < DEK_LEN + 16:
        raise VaultFormatError("Invalid password slot dimensions.")
    params = normalize_kdf_params(slot)
    kek = derive_key(master_password, salt, params)
    try:
        dek_bytes = AESGCM(bytes(kek)).decrypt(nonce, wrapped, _slot_aad(vault_id, "password"))
        if len(dek_bytes) != DEK_LEN:
            raise VaultIntegrityError("Unwrapped DEK has invalid length.")
        return bytearray(dek_bytes)
    except InvalidTag as exc:
        raise VaultIntegrityError("Incorrect master password or tampered key slot.") from exc
    finally:
        zero_bytearray(kek)


def _wrap_dek_with_recovery_key(dek, recovery_key_str: str, vault_id: str, kdf_params=None) -> dict:
    params = normalize_kdf_params(kdf_params)
    rk_bytes = bytearray(normalize_recovery_key(recovery_key_str))
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    kek = None
    try:
        kek = _derive_key_from_bytes(bytes(rk_bytes), salt, params)
        wrapped = AESGCM(bytes(kek)).encrypt(nonce, bytes(dek), _slot_aad(vault_id, "recovery_key"))
    finally:
        zero_bytearray(rk_bytes)
        if kek is not None:
            zero_bytearray(kek)
    return {
        "kdf": "argon2id",
        "time_cost": params["time_cost"],
        "memory_cost": params["memory_cost"],
        "parallelism": params["parallelism"],
        "hash_len": params["hash_len"],
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "wrapped_dek": base64.b64encode(wrapped).decode("ascii"),
        "created_at": now_iso(),
    }


def _unwrap_dek_with_recovery_key(slot: dict, recovery_key_str: str, vault_id: str) -> bytearray:
    if not isinstance(slot, dict) or slot.get("kdf") != "argon2id":
        raise VaultFormatError("Invalid recovery_key slot.")
    try:
        salt = base64.b64decode(slot["salt"], validate=True)
        nonce = base64.b64decode(slot["nonce"], validate=True)
        wrapped = base64.b64decode(slot["wrapped_dek"], validate=True)
    except Exception as exc:
        raise VaultFormatError(f"Malformed recovery_key slot: {exc}") from exc
    if len(salt) != SALT_LEN or len(nonce) != NONCE_LEN or len(wrapped) < DEK_LEN + 16:
        raise VaultFormatError("Invalid recovery_key slot dimensions.")
    params = normalize_kdf_params(slot)
    try:
        rk_bytes = bytearray(normalize_recovery_key(recovery_key_str))
    except VaultFormatError as exc:
        raise VaultIntegrityError("Invalid recovery key format.") from exc
    kek = None
    try:
        kek = _derive_key_from_bytes(bytes(rk_bytes), salt, params)
        dek_bytes = AESGCM(bytes(kek)).decrypt(nonce, wrapped, _slot_aad(vault_id, "recovery_key"))
        if len(dek_bytes) != DEK_LEN:
            raise VaultIntegrityError("Unwrapped DEK has invalid length.")
        return bytearray(dek_bytes)
    except InvalidTag as exc:
        raise VaultIntegrityError("Incorrect recovery key or tampered key slot.") from exc
    finally:
        zero_bytearray(rk_bytes)
        if kek is not None:
            zero_bytearray(kek)


def _wrap_dek_with_recovery_file_secret(dek, rkey_secret: bytes, vault_id: str) -> dict:
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    info = _slot_aad(vault_id, "recovery_file")
    kek = _derive_kek_hkdf(rkey_secret, salt, info)
    try:
        wrapped = AESGCM(bytes(kek)).encrypt(nonce, bytes(dek), info)
    finally:
        zero_bytearray(kek)
    return {
        "kdf": "hkdf-sha256",
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "wrapped_dek": base64.b64encode(wrapped).decode("ascii"),
        "created_at": now_iso(),
    }


def _unwrap_dek_with_recovery_file_secret(slot: dict, rkey_secret: bytes, vault_id: str) -> bytearray:
    if not isinstance(slot, dict) or slot.get("kdf") != "hkdf-sha256":
        raise VaultFormatError("Invalid recovery_file slot.")
    try:
        salt = base64.b64decode(slot["salt"], validate=True)
        nonce = base64.b64decode(slot["nonce"], validate=True)
        wrapped = base64.b64decode(slot["wrapped_dek"], validate=True)
    except Exception as exc:
        raise VaultFormatError(f"Malformed recovery_file slot: {exc}") from exc
    if len(salt) != SALT_LEN or len(nonce) != NONCE_LEN or len(wrapped) < DEK_LEN + 16:
        raise VaultFormatError("Invalid recovery_file slot dimensions.")
    info = _slot_aad(vault_id, "recovery_file")
    kek = _derive_kek_hkdf(rkey_secret, salt, info)
    try:
        dek_bytes = AESGCM(bytes(kek)).decrypt(nonce, wrapped, info)
        if len(dek_bytes) != DEK_LEN:
            raise VaultIntegrityError("Unwrapped DEK has invalid length.")
        return bytearray(dek_bytes)
    except InvalidTag as exc:
        raise VaultIntegrityError("Recovery file does not match this vault or was revoked.") from exc
    finally:
        zero_bytearray(kek)


def build_rkey_bytes(vault_id: str, secret_bytes: bytes, vault_name: str = "vault.rvlt") -> bytes:
    """Serialize RVKEY1 recovery file JSON bytes."""
    if len(secret_bytes) != RKEY_SECRET_LEN:
        raise VaultFormatError("Recovery file secret must be 32 bytes.")
    doc = {
        "format": RKEY_MAGIC,
        "version": 1,
        "vault_id": str(vault_id),
        "vault_name": str(vault_name or "vault.rvlt"),
        "created_at": now_iso(),
        "key": base64.b64encode(bytes(secret_bytes)).decode("ascii"),
    }
    return (json.dumps(doc, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def parse_rkey_bytes(raw_bytes: bytes) -> dict:
    """Parse and validate an RVKEY1 (.rkey) recovery file."""
    try:
        doc = json.loads(bytes(raw_bytes).decode("utf-8-sig"))
    except Exception as exc:
        raise VaultFormatError(f"Invalid .rkey file encoding: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("format") != RKEY_MAGIC:
        raise VaultFormatError("Invalid .rkey magic header (expected RVKEY1).")
    if doc.get("version") != 1:
        raise VaultFormatError(f"Unsupported .rkey version: {doc.get('version')}")
    vault_id = str(doc.get("vault_id") or "").strip()
    if not vault_id:
        raise VaultFormatError("Missing vault_id in .rkey file.")
    try:
        key_bytes = base64.b64decode(doc["key"], validate=True)
    except Exception as exc:
        raise VaultFormatError(f"Invalid .rkey secret encoding: {exc}") from exc
    if len(key_bytes) != RKEY_SECRET_LEN:
        raise VaultFormatError("Invalid .rkey secret byte length.")
    return {
        "format": RKEY_MAGIC,
        "version": 1,
        "vault_id": vault_id,
        "vault_name": str(doc.get("vault_name") or ""),
        "created_at": str(doc.get("created_at") or ""),
        "key_bytes": bytearray(key_bytes),
    }


def _sync_envelope_meta_flags(envelope: dict) -> dict:
    slots = envelope.setdefault("key_slots", {})
    has_rk = isinstance(slots.get("recovery_key"), dict)
    has_rf = isinstance(slots.get("recovery_file"), dict)
    envelope["has_recovery_key"] = has_rk
    envelope["has_recovery_file"] = has_rf
    envelope["password_hint"] = sanitize_hint(envelope.get("password_hint", ""))
    timestamps = []
    if has_rk and slots["recovery_key"].get("created_at"):
        timestamps.append(str(slots["recovery_key"]["created_at"]))
    if has_rf and slots["recovery_file"].get("created_at"):
        timestamps.append(str(slots["recovery_file"]["created_at"]))
    envelope["recovery_created_at"] = max(timestamps) if timestamps else ""
    return envelope


# =============================================================================
# ENCRYPT / PARSE / DECRYPT (RVLT1 & RVLT2)
# =============================================================================

def encrypt_vault_bytes(payload: dict, key, salt: bytes, kdf_params=None) -> bytes:
    """
    Legacy RVLT1 encryption (kept for full backwards compatibility & tests).
    Format: RVLT1 (5B) + header_len (4B) + header_json + ciphertext_with_16B_tag
    """
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise VaultError("Encryption key must be 32 bytes.")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) != SALT_LEN:
        raise VaultFormatError(f"Salt must be {SALT_LEN} bytes.")

    params = normalize_kdf_params(kdf_params)
    nonce = os.urandom(NONCE_LEN)

    header = {
        "v": FORMAT_VERSION_V1,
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
    aad = MAGIC_V1 + header_len_bytes + header_bytes

    plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ciphertext_and_tag = AESGCM(bytes(key)).encrypt(nonce, plaintext, aad)
    return aad + ciphertext_and_tag


def encrypt_vault_v2_bytes(payload: dict, dek, envelope: dict) -> bytes:
    """
    RVLT2 Envelope Encryption:
    Format: RVLT2 (5B) + header_len (4B) + header_json (key_slots + meta) + AES-256-GCM(DEK, payload, AAD)
    """
    if not isinstance(dek, (bytes, bytearray)) or len(dek) != DEK_LEN:
        raise VaultError("DEK must be 32 bytes.")
    if not isinstance(envelope, dict) or not envelope.get("vault_id"):
        raise VaultFormatError("RVLT2 envelope requires vault_id.")
    slots = envelope.get("key_slots")
    if not isinstance(slots, dict) or not isinstance(slots.get("password"), dict):
        raise VaultFormatError("RVLT2 envelope requires a password key slot.")

    _sync_envelope_meta_flags(envelope)
    nonce = os.urandom(NONCE_LEN)

    clean_slots = {"password": copy.deepcopy(slots["password"])}
    if isinstance(slots.get("recovery_key"), dict):
        clean_slots["recovery_key"] = copy.deepcopy(slots["recovery_key"])
    if isinstance(slots.get("recovery_file"), dict):
        clean_slots["recovery_file"] = copy.deepcopy(slots["recovery_file"])

    header = {
        "v": FORMAT_VERSION_V2,
        "vault_id": str(envelope["vault_id"]),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "password_hint": envelope["password_hint"],
        "has_recovery_key": envelope["has_recovery_key"],
        "has_recovery_file": envelope["has_recovery_file"],
        "recovery_created_at": envelope["recovery_created_at"],
        "key_slots": clean_slots,
    }
    header_bytes = json.dumps(header, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")
    header_len_bytes = struct.pack(">I", len(header_bytes))
    aad = MAGIC_V2 + header_len_bytes + header_bytes

    plaintext = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    ciphertext_and_tag = AESGCM(bytes(dek)).encrypt(nonce, plaintext, aad)
    return aad + ciphertext_and_tag


def parse_vault_header(raw: bytes):
    """
    Parse and validate either RVLT1 or RVLT2 binary header.
    Returns (parsed_dict, aad_bytes, ciphertext_and_tag).
    """
    if not isinstance(raw, (bytes, bytearray)):
        raise VaultFormatError("Vault data must be bytes.")
    raw = bytes(raw)
    min_len = 5 + 4 + 2 + 16
    if len(raw) < min_len:
        raise VaultFormatError("Vault file is too short or truncated.")

    magic = raw[:5]
    if magic not in (MAGIC_V1, MAGIC_V2):
        raise VaultFormatError("Invalid vault magic header (expected RVLT1 or RVLT2).")

    header_len = struct.unpack(">I", raw[5:9])[0]
    header_start = 9
    header_end = header_start + header_len
    if header_len == 0 or header_len > 131072 or header_end + 16 > len(raw):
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

    if magic == MAGIC_V1:
        if header.get("v") != FORMAT_VERSION_V1:
            raise VaultFormatError(f"Unsupported RVLT1 format version: {header.get('v')}")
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
            "version": FORMAT_VERSION_V1,
            "magic": "RVLT1",
            "kdf": "argon2id",
            "kdf_params": kdf_params,
            "salt": salt,
            "nonce": nonce,
            "vault_id": "",
            "password_hint": "",
            "has_recovery_key": False,
            "has_recovery_file": False,
            "recovery_created_at": "",
            "key_slots": {},
            "raw_header": header,
        }
        return parsed, aad, ciphertext

    # RVLT2
    if header.get("v") != FORMAT_VERSION_V2:
        raise VaultFormatError(f"Unsupported RVLT2 format version: {header.get('v')}")
    vault_id = str(header.get("vault_id") or "").strip()
    if not vault_id:
        raise VaultFormatError("Missing vault_id in RVLT2 header.")
    try:
        nonce = base64.b64decode(header["nonce"], validate=True)
    except Exception as exc:
        raise VaultFormatError(f"Invalid RVLT2 nonce encoding: {exc}") from exc
    if len(nonce) != NONCE_LEN:
        raise VaultFormatError("Invalid RVLT2 nonce length.")
    slots = header.get("key_slots")
    if not isinstance(slots, dict) or not isinstance(slots.get("password"), dict):
        raise VaultFormatError("RVLT2 header missing password key slot.")

    parsed = {
        "version": FORMAT_VERSION_V2,
        "magic": "RVLT2",
        "vault_id": vault_id,
        "nonce": nonce,
        "password_hint": sanitize_hint(header.get("password_hint", "")),
        "has_recovery_key": isinstance(slots.get("recovery_key"), dict),
        "has_recovery_file": isinstance(slots.get("recovery_file"), dict),
        "recovery_created_at": str(header.get("recovery_created_at") or ""),
        "key_slots": copy.deepcopy(slots),
        "kdf_params": normalize_kdf_params(slots["password"]),
        "raw_header": header,
    }
    return parsed, aad, ciphertext


def read_vault_meta(vault_path: str) -> dict:
    """Safely read non-sensitive header metadata from a locked RVLT1/RVLT2 file."""
    abs_path = os.path.abspath(vault_path)
    if not os.path.isfile(abs_path):
        return {
            "exists": False,
            "format_version": 0,
            "vault_id": "",
            "password_hint": "",
            "has_recovery_key": False,
            "has_recovery_file": False,
            "recovery_created_at": "",
        }
    with open(abs_path, "rb") as f:
        raw = f.read()
    parsed, _, _ = parse_vault_header(raw)
    return {
        "exists": True,
        "format_version": parsed["version"],
        "vault_id": parsed["vault_id"],
        "password_hint": parsed["password_hint"],
        "has_recovery_key": bool(parsed["has_recovery_key"]),
        "has_recovery_file": bool(parsed["has_recovery_file"]),
        "recovery_created_at": parsed["recovery_created_at"],
    }


def _decrypt_payload_with_dek(parsed: dict, aad: bytes, ciphertext: bytes, dek) -> dict:
    try:
        plaintext = AESGCM(bytes(dek)).decrypt(parsed["nonce"], ciphertext, aad)
    except InvalidTag as exc:
        raise VaultIntegrityError("Vault integrity check failed or incorrect key.") from exc
    except Exception as exc:
        raise VaultIntegrityError(f"Vault decryption error: {exc}") from exc

    try:
        payload = json.loads(plaintext.decode("utf-8"))
    except Exception as exc:
        raise VaultIntegrityError(f"Decrypted vault payload is not valid JSON: {exc}") from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("entries"), list):
        raise VaultIntegrityError("Vault payload structure is invalid.")
    return payload


def decrypt_vault_bytes_with_key(raw: bytes, key) -> dict:
    """Decrypt raw RVLT1 or RVLT2 bytes with an already-derived key / DEK."""
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise VaultError("Decryption key must be 32 bytes.")
    parsed, aad, ciphertext = parse_vault_header(raw)
    return _decrypt_payload_with_dek(parsed, aad, ciphertext, key)


def decrypt_vault_bytes(raw: bytes, master_password: str):
    """
    Backwards-compatible decrypt helper (supports RVLT1 & RVLT2).
    Returns (payload_dict, key_or_dek_bytearray, salt_bytes, kdf_params).
    """
    parsed, aad, ciphertext = parse_vault_header(raw)
    if parsed["version"] == FORMAT_VERSION_V1:
        key = derive_key(master_password, parsed["salt"], parsed["kdf_params"])
        try:
            payload = _decrypt_payload_with_dek(parsed, aad, ciphertext, key)
            return payload, key, parsed["salt"], parsed["kdf_params"]
        except Exception:
            zero_bytearray(key)
            raise

    # RVLT2
    pw_slot = parsed["key_slots"]["password"]
    dek = _unwrap_dek_with_password(pw_slot, master_password, parsed["vault_id"])
    try:
        payload = _decrypt_payload_with_dek(parsed, aad, ciphertext, dek)
        pw_salt = base64.b64decode(pw_slot["salt"])
        return payload, dek, pw_salt, parsed["kdf_params"]
    except Exception:
        zero_bytearray(dek)
        raise


def decrypt_vault_any_bytes(raw: bytes, master_password: str):
    """
    Decrypt either RVLT1 or RVLT2 bytes and return structured (payload, dek_bytearray, envelope).
    """
    parsed, aad, ciphertext = parse_vault_header(raw)
    if parsed["version"] == FORMAT_VERSION_V1:
        key = derive_key(master_password, parsed["salt"], parsed["kdf_params"])
        try:
            payload = _decrypt_payload_with_dek(parsed, aad, ciphertext, key)
            envelope = {
                "format_version": FORMAT_VERSION_V1,
                "vault_id": "",
                "legacy_salt": parsed["salt"],
                "kdf_params": parsed["kdf_params"],
                "password_hint": "",
                "has_recovery_key": False,
                "has_recovery_file": False,
                "recovery_created_at": "",
                "key_slots": {},
            }
            return payload, key, envelope
        except Exception:
            zero_bytearray(key)
            raise

    pw_slot = parsed["key_slots"]["password"]
    dek = _unwrap_dek_with_password(pw_slot, master_password, parsed["vault_id"])
    try:
        payload = _decrypt_payload_with_dek(parsed, aad, ciphertext, dek)
        envelope = {
            "format_version": FORMAT_VERSION_V2,
            "vault_id": parsed["vault_id"],
            "kdf_params": parsed["kdf_params"],
            "password_hint": parsed["password_hint"],
            "has_recovery_key": parsed["has_recovery_key"],
            "has_recovery_file": parsed["has_recovery_file"],
            "recovery_created_at": parsed["recovery_created_at"],
            "key_slots": parsed["key_slots"],
        }
        return payload, dek, envelope
    except Exception:
        zero_bytearray(dek)
        raise


# =============================================================================
# ATOMIC STORAGE & ROTATING ENCRYPTED BACKUPS
# =============================================================================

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
    """Legacy RVLT1 atomic save (kept for compatibility with RVLT1 tests/callers)."""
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


def save_vault_envelope_file(
    vault_path: str,
    payload: dict,
    dek,
    envelope: dict,
    create_backup: bool = True,
    max_backups: int = BACKUP_RETENTION,
):
    """Atomically save vault in either RVLT1 or RVLT2 format according to envelope."""
    abs_path = os.path.abspath(vault_path)
    backup_path = None
    if create_backup and os.path.isfile(abs_path):
        backup_path = rotate_encrypted_backup(abs_path, max_backups=max_backups)

    payload["updated_at"] = now_iso()
    if envelope.get("format_version") == FORMAT_VERSION_V1:
        encrypted = encrypt_vault_bytes(
            payload,
            dek,
            envelope["legacy_salt"],
            kdf_params=envelope.get("kdf_params"),
        )
    else:
        encrypted = encrypt_vault_v2_bytes(payload, dek, envelope)

    atomic_write_bytes(abs_path, encrypted)
    return {
        "vault_path": abs_path,
        "backup_path": backup_path,
        "bytes_written": len(encrypted),
    }


def load_vault_file(vault_path: str, master_password: str):
    """Read and decrypt RVLT1/RVLT2 vault file (legacy 4-tuple return)."""
    abs_path = os.path.abspath(vault_path)
    if not os.path.isfile(abs_path):
        raise FileNotFoundError(f"Vault file not found: {abs_path}")
    with open(abs_path, "rb") as f:
        raw = f.read()
    return decrypt_vault_bytes(raw, master_password)


def load_vault_any(vault_path: str, master_password: str):
    """Read and decrypt RVLT1 or RVLT2 vault file. Returns (payload, dek, envelope)."""
    abs_path = os.path.abspath(vault_path)
    if not os.path.isfile(abs_path):
        raise FileNotFoundError(f"Vault file not found: {abs_path}")
    with open(abs_path, "rb") as f:
        raw = f.read()
    return decrypt_vault_any_bytes(raw, master_password)


def verify_vault_file_with_key(vault_path: str, key) -> bool:
    """Read vault file from disk and verify AES-256-GCM integrity with the given key/DEK."""
    abs_path = os.path.abspath(vault_path)
    if not os.path.isfile(abs_path):
        return False
    with open(abs_path, "rb") as f:
        raw = f.read()
    decrypt_vault_bytes_with_key(raw, key)
    return True


def create_new_vault_file(vault_path: str, master_password: str, kdf_params=None):
    """Create a legacy RVLT1 vault file (kept for RVLT1 backwards-compat unit tests)."""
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


def create_vault_v2_file(
    vault_path: str,
    master_password: str,
    password_hint: str = "",
    kdf_params=None,
    with_recovery_key: bool = False,
):
    """
    Create a brand-new RVLT2 envelope-encrypted vault file.
    Returns (payload, dek_bytearray, envelope_dict, recovery_key_or_none).
    """
    params = normalize_kdf_params(kdf_params)
    vault_id = uuid.uuid4().hex
    dek = bytearray(os.urandom(DEK_LEN))
    payload = create_empty_vault_payload()
    recovery_key = None
    try:
        pw_slot = _wrap_dek_with_password(dek, master_password, vault_id, params)
        envelope = {
            "format_version": FORMAT_VERSION_V2,
            "vault_id": vault_id,
            "kdf_params": params,
            "password_hint": sanitize_hint(password_hint),
            "key_slots": {"password": pw_slot},
        }
        if with_recovery_key:
            recovery_key = generate_recovery_key()
            envelope["key_slots"]["recovery_key"] = _wrap_dek_with_recovery_key(
                dek, recovery_key, vault_id, params
            )
        _sync_envelope_meta_flags(envelope)
        save_vault_envelope_file(vault_path, payload, dek, envelope, create_backup=False)
        return payload, dek, envelope, recovery_key
    except Exception:
        zero_bytearray(dek)
        raise


def verify_master_password_for_envelope(master_password: str, dek, envelope: dict) -> bool:
    """Constant-time verification of master_password against active RVLT1 or RVLT2 session."""
    if not isinstance(master_password, str) or not master_password:
        return False
    if envelope.get("format_version") == FORMAT_VERSION_V1:
        check_key = derive_key(master_password, envelope["legacy_salt"], envelope.get("kdf_params"))
        try:
            return hmac.compare_digest(bytes(check_key), bytes(dek))
        finally:
            zero_bytearray(check_key)

    pw_slot = (envelope.get("key_slots") or {}).get("password")
    if not isinstance(pw_slot, dict):
        return False
    try:
        unwrapped = _unwrap_dek_with_password(pw_slot, master_password, envelope["vault_id"])
    except VaultError:
        return False
    try:
        return hmac.compare_digest(bytes(unwrapped), bytes(dek))
    finally:
        zero_bytearray(unwrapped)


def upgrade_v1_to_v2_envelope(
    payload: dict,
    master_password: str,
    password_hint: str = "",
    kdf_params=None,
):
    """
    Build a fresh RVLT2 envelope + fresh 256-bit DEK from a verified RVLT1 session.
    Caller persists atomically via save_vault_envelope_file(..., create_backup=True).
    """
    params = normalize_kdf_params(kdf_params)
    vault_id = uuid.uuid4().hex
    new_dek = bytearray(os.urandom(DEK_LEN))
    try:
        pw_slot = _wrap_dek_with_password(new_dek, master_password, vault_id, params)
        envelope = {
            "format_version": FORMAT_VERSION_V2,
            "vault_id": vault_id,
            "kdf_params": params,
            "password_hint": sanitize_hint(password_hint),
            "key_slots": {"password": pw_slot},
        }
        _sync_envelope_meta_flags(envelope)
        return new_dek, envelope
    except Exception:
        zero_bytearray(new_dek)
        raise


def attach_recovery_key_slot(envelope: dict, dek, kdf_params=None):
    """Generate a new 160-bit recovery key and replace any existing recovery_key slot."""
    if envelope.get("format_version") != FORMAT_VERSION_V2:
        raise VaultFormatError("Envelope must be RVLT2 to attach recovery_key slot.")
    params = normalize_kdf_params(kdf_params or envelope.get("kdf_params"))
    rk = generate_recovery_key()
    slot = _wrap_dek_with_recovery_key(dek, rk, envelope["vault_id"], params)
    updated = copy.deepcopy(envelope)
    updated["key_slots"]["recovery_key"] = slot
    _sync_envelope_meta_flags(updated)
    return rk, updated


def revoke_recovery_key_slot(envelope: dict) -> dict:
    """Permanently remove the recovery_key slot from an RVLT2 envelope."""
    updated = copy.deepcopy(envelope)
    if isinstance(updated.get("key_slots"), dict):
        updated["key_slots"].pop("recovery_key", None)
    _sync_envelope_meta_flags(updated)
    return updated


def attach_recovery_file_slot(envelope: dict, dek, vault_name: str = "vault.rvlt"):
    """Generate a new 32-byte .rkey secret, build RVKEY1 bytes, and replace recovery_file slot."""
    if envelope.get("format_version") != FORMAT_VERSION_V2:
        raise VaultFormatError("Envelope must be RVLT2 to attach recovery_file slot.")
    secret_buf = bytearray(secrets.token_bytes(RKEY_SECRET_LEN))
    try:
        slot = _wrap_dek_with_recovery_file_secret(dek, bytes(secret_buf), envelope["vault_id"])
        rkey_bytes = build_rkey_bytes(envelope["vault_id"], bytes(secret_buf), vault_name=vault_name)
    finally:
        zero_bytearray(secret_buf)
    updated = copy.deepcopy(envelope)
    updated["key_slots"]["recovery_file"] = slot
    _sync_envelope_meta_flags(updated)
    return rkey_bytes, updated


def revoke_recovery_file_slot(envelope: dict) -> dict:
    """Permanently remove the recovery_file slot from an RVLT2 envelope."""
    updated = copy.deepcopy(envelope)
    if isinstance(updated.get("key_slots"), dict):
        updated["key_slots"].pop("recovery_file", None)
    _sync_envelope_meta_flags(updated)
    return updated


def unlock_with_recovery_key(vault_path: str, recovery_key_str: str):
    """Unlock an RVLT2 vault using its recovery_key slot. Returns (payload, dek, envelope)."""
    abs_path = os.path.abspath(vault_path)
    if not os.path.isfile(abs_path):
        raise FileNotFoundError(f"Vault file not found: {abs_path}")
    with open(abs_path, "rb") as f:
        raw = f.read()
    parsed, aad, ciphertext = parse_vault_header(raw)
    if parsed["version"] != FORMAT_VERSION_V2:
        raise VaultSlotMissingError("Legacy RVLT1 vault does not have a recovery key slot.")
    slot = parsed["key_slots"].get("recovery_key")
    if not isinstance(slot, dict):
        raise VaultSlotMissingError("No recovery key configured for this vault.")

    dek = _unwrap_dek_with_recovery_key(slot, recovery_key_str, parsed["vault_id"])
    try:
        payload = _decrypt_payload_with_dek(parsed, aad, ciphertext, dek)
        envelope = {
            "format_version": FORMAT_VERSION_V2,
            "vault_id": parsed["vault_id"],
            "kdf_params": parsed["kdf_params"],
            "password_hint": parsed["password_hint"],
            "has_recovery_key": parsed["has_recovery_key"],
            "has_recovery_file": parsed["has_recovery_file"],
            "recovery_created_at": parsed["recovery_created_at"],
            "key_slots": parsed["key_slots"],
        }
        return payload, dek, envelope
    except Exception:
        zero_bytearray(dek)
        raise


def unlock_with_recovery_file(vault_path: str, rkey_path: str = None, rkey_bytes: bytes = None):
    """Unlock an RVLT2 vault using a .rkey (RVKEY1) file. Verifies vault_id match."""
    abs_path = os.path.abspath(vault_path)
    if not os.path.isfile(abs_path):
        raise FileNotFoundError(f"Vault file not found: {abs_path}")
    if rkey_bytes is None:
        if not rkey_path or not os.path.isfile(os.path.abspath(rkey_path)):
            raise FileNotFoundError("Recovery file (.rkey) not found.")
        with open(os.path.abspath(rkey_path), "rb") as rf:
            rkey_bytes = rf.read()

    rkey_info = parse_rkey_bytes(rkey_bytes)
    try:
        with open(abs_path, "rb") as f:
            raw = f.read()
        parsed, aad, ciphertext = parse_vault_header(raw)
        if parsed["version"] != FORMAT_VERSION_V2:
            raise VaultSlotMissingError("Legacy RVLT1 vault does not have a recovery file slot.")
        if rkey_info["vault_id"] != parsed["vault_id"]:
            raise VaultKeyMismatchError("Recovery file belongs to a different vault.")
        slot = parsed["key_slots"].get("recovery_file")
        if not isinstance(slot, dict):
            raise VaultSlotMissingError("No recovery file slot configured for this vault.")

        dek = _unwrap_dek_with_recovery_file_secret(slot, bytes(rkey_info["key_bytes"]), parsed["vault_id"])
        try:
            payload = _decrypt_payload_with_dek(parsed, aad, ciphertext, dek)
            envelope = {
                "format_version": FORMAT_VERSION_V2,
                "vault_id": parsed["vault_id"],
                "kdf_params": parsed["kdf_params"],
                "password_hint": parsed["password_hint"],
                "has_recovery_key": parsed["has_recovery_key"],
                "has_recovery_file": parsed["has_recovery_file"],
                "recovery_created_at": parsed["recovery_created_at"],
                "key_slots": parsed["key_slots"],
            }
            return payload, dek, envelope
        except Exception:
            zero_bytearray(dek)
            raise
    finally:
        zero_bytearray(rkey_info["key_bytes"])


def reset_master_password_with_recovery(
    vault_path: str,
    new_password: str,
    recovery_key: str = None,
    rkey_path: str = None,
    rkey_bytes: bytes = None,
    new_hint=None,
    rotate_recovery: bool = False,
    kdf_params=None,
):
    """
    Unwrap DEK via recovery_key OR .rkey recovery_file, re-wrap the password slot
    with new_password (fresh 16-byte salt), invalidating the old password.
    Optionally rotates the used recovery slot and returns rotated artifact info.
    """
    if not isinstance(new_password, str) or len(new_password) < 8:
        raise VaultError("New master password must be at least 8 characters.")

    used_mode = ""
    if recovery_key:
        used_mode = "recovery_key"
        payload, dek, envelope = unlock_with_recovery_key(vault_path, recovery_key)
    elif rkey_path or rkey_bytes is not None:
        used_mode = "recovery_file"
        payload, dek, envelope = unlock_with_recovery_file(vault_path, rkey_path=rkey_path, rkey_bytes=rkey_bytes)
    else:
        raise VaultError("Either recovery_key or recovery file must be provided.")

    rotated_info = {}
    try:
        params = normalize_kdf_params(kdf_params or envelope.get("kdf_params"))
        envelope["key_slots"]["password"] = _wrap_dek_with_password(
            dek, new_password, envelope["vault_id"], params
        )
        envelope["kdf_params"] = params
        if new_hint is not None:
            envelope["password_hint"] = sanitize_hint(new_hint)

        if rotate_recovery:
            if used_mode == "recovery_key":
                new_rk, envelope = attach_recovery_key_slot(envelope, dek, kdf_params=params)
                rotated_info["new_recovery_key"] = new_rk
            elif used_mode == "recovery_file":
                new_rkey_bytes, envelope = attach_recovery_file_slot(
                    envelope, dek, vault_name=os.path.basename(os.path.abspath(vault_path))
                )
                rotated_info["new_rkey_bytes"] = new_rkey_bytes

        _sync_envelope_meta_flags(envelope)
        save_vault_envelope_file(vault_path, payload, dek, envelope, create_backup=True)
        return payload, dek, envelope, rotated_info
    except Exception:
        zero_bytearray(dek)
        raise


def reencrypt_vault_with_new_password(
    vault_path: str,
    payload: dict,
    new_master_password: str,
    kdf_params=None,
):
    """Legacy RVLT1 re-encrypt helper (kept for backwards compatibility)."""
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
# PRINTABLE EMERGENCY KIT HTML GENERATOR (OFFLINE, @media print)
# =============================================================================

def render_emergency_kit_html(
    vault_name: str,
    vault_id: str,
    created_at: str,
    recovery_key: str,
    lang: str = "tr",
    password_hint: str = "",
) -> str:
    """Render a clean, self-contained, single-page printable HTML Emergency Kit."""
    is_en = str(lang or "tr").strip().lower() == "en"
    e = _html.escape

    title = "Revs Vault Studio — Emergency Recovery Kit" if is_en else "Revs Vault Studio — Acil Durum Kurtarma Kartı"
    subtitle = (
        "Offline Cryptographic Recovery Card (RVLT2 Envelope)"
        if is_en
        else "Çevrimdışı Kriptografik Kurtarma Kartı (RVLT2 Zarf Şifreleme)"
    )
    warn_title = "CRITICAL SECURITY WARNING" if is_en else "KRİTİK GÜVENLİK UYARISI"
    warn_body = (
        "Print this page and store the paper copy in a physically safe place. "
        "PERMANENTLY DELETE this HTML file from your computer right after printing! "
        "Anyone holding this Recovery Key and your .rvlt vault file can reset your master password and decrypt your vault."
        if is_en
        else "Bu sayfayı yazdırıp fiziksel olarak güvenli bir yerde saklayın. "
        "Yazdırdıktan sonra bu HTML dosyasını bilgisayarınızdan KALICI OLARAK SİLİN! "
        "Bu Kurtarma Anahtarına ve .rvlt kasa dosyanıza sahip olan herkes ana şifrenizi sıfırlayıp kasanızı açabilir."
    )
    lbl_vault = "Vault File" if is_en else "Kasa Dosyası"
    lbl_id = "Vault ID" if is_en else "Kasa Kimliği"
    lbl_date = "Created (UTC)" if is_en else "Oluşturulma (UTC)"
    lbl_hint = "Password Hint" if is_en else "Şifre İpucu"
    lbl_key = "160-BIT RECOVERY KEY" if is_en else "160-BİT KURTARMA ANAHTARI"
    steps_title = "How to Recover Your Vault" if is_en else "Kasanızı Nasıl Kurtarırsınız?"
    steps = (
        [
            "Open Revs Vault Studio and select your encrypted .rvlt vault file on the Lock Screen.",
            "Click \"Forgot Password?\" below the master password field.",
            "Choose the \"Recovery Key\" tab and type the Recovery Key printed above (case & dashes are optional).",
            "Enter a new strong Master Password to re-encrypt the password slot and unlock all your saved entries.",
        ]
        if is_en
        else [
            "Revs Vault Studio uygulamasını açın ve kilit ekranında şifreli .rvlt kasa dosyanızı seçin.",
            "Ana şifre alanının altındaki \"Şifremi Unuttum\" bağlantısına tıklayın.",
            "\"Kurtarma Anahtarı ile\" sekmesini seçip yukarıdaki Kurtarma Anahtarını girin (büyük/küçük harf ve tire zorunlu değildir).",
            "Yeni ve güçlü bir Ana Şifre belirleyin; kasanız tüm kayıtlarınızla birlikte doğrudan açılacaktır.",
        ]
    )
    footer_note = (
        "Generated offline by Revs Vault Studio v1.1.0 — Revs Studio"
        if is_en
        else "Revs Vault Studio v1.1.0 tarafından çevrimdışı üretildi — Revs Studio"
    )

    hint_row = ""
    if password_hint:
        hint_row = f'<div class="meta-item"><span class="meta-lbl">{e(lbl_hint)}</span><span class="meta-val">{e(password_hint)}</span></div>'

    steps_html = "".join(f"<li>{e(s)}</li>" for s in steps)

    return f"""<!DOCTYPE html>
<html lang="{'en' if is_en else 'tr'}">
<head>
  <meta charset="UTF-8">
  <title>{e(title)}</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{
      font-family: "Segoe UI", system-ui, -apple-system, Arial, sans-serif;
      background: #F4F5F8;
      color: #111827;
      padding: 28px;
      line-height: 1.5;
    }}
    .card {{
      max-width: 760px;
      margin: 0 auto;
      background: #FFFFFF;
      border: 2px solid #7E22CE;
      border-radius: 14px;
      padding: 32px 34px;
      box-shadow: 0 10px 30px rgba(0, 0, 0, 0.08);
    }}
    .header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      border-bottom: 2px solid #E5E7EB;
      padding-bottom: 16px;
      margin-bottom: 20px;
    }}
    .brand h1 {{ font-size: 22px; font-weight: 800; color: #111827; letter-spacing: 0.02em; }}
    .brand p {{ font-size: 13px; color: #6B7280; margin-top: 2px; }}
    .badge {{
      padding: 6px 12px;
      border-radius: 999px;
      background: #F3E8FF;
      border: 1px solid #C084FC;
      color: #6B21A8;
      font-weight: 800;
      font-size: 12px;
      letter-spacing: 0.08em;
    }}
    .warning-box {{
      background: #FEF2F2;
      border: 1.5px solid #DC2626;
      border-radius: 10px;
      padding: 14px 16px;
      margin-bottom: 22px;
    }}
    .warning-box strong {{
      display: block;
      color: #991B1B;
      font-size: 13px;
      letter-spacing: 0.05em;
      margin-bottom: 4px;
    }}
    .warning-box p {{ color: #7F1D1D; font-size: 12.5px; }}
    .meta-grid {{
      display: grid;
      grid-template-columns: repeat(2, 1fr);
      gap: 12px;
      margin-bottom: 22px;
    }}
    .meta-item {{
      border: 1px solid #E5E7EB;
      border-radius: 8px;
      padding: 10px 12px;
      background: #F9FAFB;
    }}
    .meta-lbl {{
      display: block;
      font-size: 11px;
      font-weight: 700;
      text-transform: uppercase;
      color: #6B7280;
      letter-spacing: 0.06em;
    }}
    .meta-val {{
      display: block;
      font-size: 13.5px;
      font-weight: 600;
      color: #111827;
      margin-top: 2px;
      word-break: break-all;
    }}
    .key-box {{
      border: 2px dashed #7E22CE;
      background: #FAF5FF;
      border-radius: 12px;
      padding: 20px;
      text-align: center;
      margin-bottom: 22px;
    }}
    .key-box small {{
      display: block;
      font-size: 11px;
      font-weight: 800;
      letter-spacing: 0.12em;
      color: #6B21A8;
      margin-bottom: 10px;
    }}
    .key-code {{
      font-family: "Cascadia Code", "Consolas", "Courier New", monospace;
      font-size: 20px;
      font-weight: 800;
      letter-spacing: 0.08em;
      color: #111827;
      word-break: break-all;
    }}
    .steps h2 {{
      font-size: 15px;
      font-weight: 700;
      margin-bottom: 10px;
      color: #111827;
    }}
    .steps ol {{
      padding-left: 20px;
      font-size: 13px;
      color: #374151;
    }}
    .steps li {{ margin-bottom: 6px; }}
    .footer {{
      margin-top: 24px;
      padding-top: 12px;
      border-top: 1px solid #E5E7EB;
      font-size: 11.5px;
      color: #6B7280;
      text-align: center;
    }}
    @media print {{
      body {{ background: #FFFFFF; padding: 0; }}
      .card {{ box-shadow: none; max-width: 100%; border-width: 1.5px; }}
    }}
  </style>
</head>
<body>
  <article class="card">
    <header class="header">
      <div class="brand">
        <h1>{e(title)}</h1>
        <p>{e(subtitle)}</p>
      </div>
      <span class="badge">R · E · V · S</span>
    </header>

    <section class="warning-box">
      <strong>{e(warn_title)}</strong>
      <p>{e(warn_body)}</p>
    </section>

    <section class="meta-grid">
      <div class="meta-item"><span class="meta-lbl">{e(lbl_vault)}</span><span class="meta-val">{e(vault_name)}</span></div>
      <div class="meta-item"><span class="meta-lbl">{e(lbl_date)}</span><span class="meta-val">{e(created_at)}</span></div>
      <div class="meta-item"><span class="meta-lbl">{e(lbl_id)}</span><span class="meta-val">{e(vault_id)}</span></div>
      {hint_row}
    </section>

    <section class="key-box">
      <small>{e(lbl_key)}</small>
      <div class="key-code">{e(recovery_key)}</div>
    </section>

    <section class="steps">
      <h2>{e(steps_title)}</h2>
      <ol>{steps_html}</ol>
    </section>

    <footer class="footer">{e(footer_note)}</footer>
  </article>
</body>
</html>
"""


# =============================================================================
# RFC 6238 TOTP (Pure Python hmac + hashlib)
# =============================================================================

def parse_totp_secret(secret_or_uri: str) -> dict:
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
    word_count = max(3, min(8, int(word_count)))
    sep = str(separator) if separator in ("-", "_", ".", " ", "/") else "-"

    words = [secrets.choice(PASSPHRASE_WORDLIST) for _ in range(word_count)]
    if capitalize:
        words = [w.capitalize() for w in words]
    if include_number:
        num = secrets.randbelow(90) + 10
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
