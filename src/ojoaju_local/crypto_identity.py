"""
ojoaju-local :: crypto_identity.py
===================================
Módulo de identidad criptográfica soberana para el cliente local de Ojoaju.

Responsabilidades:
  - Generar par de claves Ed25519
  - Derivar el Node ID (DID) como did:ojoaju:<Base58(SHA256(PK))>
  - Persistir la clave privada cifrada con AES-256-GCM + contraseña maestra
  - Exponer firmas Ed25519 para commits y pairing sin exponer la SK en texto plano

Spec de referencia: docs/es/CRYPTO_IDENTITY.md
"""

from __future__ import annotations

import base64
import json
import os
import hashlib
import secrets
from pathlib import Path
from typing import Optional

# --- Dependencias de la librería `cryptography` ---
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives import serialization


# ---------------------------------------------------------------------------
# Constantes
# ---------------------------------------------------------------------------

DID_PREFIX = "did:ojoaju:"
IDENTITY_FILENAME = "identity.json"
KEYSTORE_FILENAME = "keystore.enc"

# Parámetros Scrypt para derivación de clave desde contraseña maestra
# N=2^17 es agresivo pero seguro para hardware moderno; bajar a 2^15 en tests.
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_KEY_LEN = 32  # 256 bits → clave AES-256


# ---------------------------------------------------------------------------
# Utilidades de codificación
# ---------------------------------------------------------------------------

BASE58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _base58_encode(data: bytes) -> str:
    """Codifica bytes en Base58 (Bitcoin-style, sin checksum)."""
    count = 0
    for byte in data:
        if byte == 0:
            count += 1
        else:
            break

    num = int.from_bytes(data, "big")
    result = []
    while num > 0:
        num, remainder = divmod(num, 58)
        result.append(BASE58_ALPHABET[remainder:remainder + 1])
    result.extend([BASE58_ALPHABET[0:1]] * count)
    return b"".join(reversed(result)).decode("ascii")


def _derive_did(public_key_bytes: bytes) -> str:
    """
    Deriva el DID del usuario a partir de la clave pública Ed25519.

    did:ojoaju:<Base58(SHA256(PK))>
    """
    sha256_hash = hashlib.sha256(public_key_bytes).digest()
    return DID_PREFIX + _base58_encode(sha256_hash)


# ---------------------------------------------------------------------------
# Derivación de clave simétrica desde contraseña maestra (Scrypt + AES-GCM)
# ---------------------------------------------------------------------------

def _derive_aes_key(password: str, salt: bytes) -> bytes:
    """Deriva una clave AES-256 desde la contraseña maestra usando Scrypt."""
    kdf = Scrypt(salt=salt, length=SCRYPT_KEY_LEN, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(password.encode("utf-8"))


def _encrypt_private_key(private_key: Ed25519PrivateKey, password: str) -> dict:
    """
    Cifra la clave privada Ed25519 con AES-256-GCM usando una clave derivada
    de la contraseña maestra del usuario vía Scrypt.

    Retorna un dict con los parámetros necesarios para descifrar:
    {
        "kdf": "scrypt",
        "scrypt_n": int,
        "scrypt_r": int,
        "scrypt_p": int,
        "salt_hex": str,
        "nonce_hex": str,
        "ciphertext_hex": str
    }
    """
    raw_private = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )

    salt = secrets.token_bytes(32)
    nonce = secrets.token_bytes(12)  # AES-GCM estándar: 96 bits

    aes_key = _derive_aes_key(password, salt)
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(nonce, raw_private, None)  # AAD = None

    return {
        "kdf": "scrypt",
        "scrypt_n": SCRYPT_N,
        "scrypt_r": SCRYPT_R,
        "scrypt_p": SCRYPT_P,
        "salt_hex": salt.hex(),
        "nonce_hex": nonce.hex(),
        "ciphertext_hex": ciphertext.hex(),
    }


def _decrypt_private_key(keystore: dict, password: str) -> Ed25519PrivateKey:
    """
    Descifra la clave privada desde el keystore cifrado usando la contraseña.

    Raises:
        ValueError: Si la contraseña es incorrecta (tag AES-GCM inválido).
    """
    salt = bytes.fromhex(keystore["salt_hex"])
    nonce = bytes.fromhex(keystore["nonce_hex"])
    ciphertext = bytes.fromhex(keystore["ciphertext_hex"])

    n = keystore.get("scrypt_n", SCRYPT_N)
    r = keystore.get("scrypt_r", SCRYPT_R)
    p = keystore.get("scrypt_p", SCRYPT_P)

    kdf = Scrypt(salt=salt, length=SCRYPT_KEY_LEN, n=n, r=r, p=p)
    aes_key = kdf.derive(password.encode("utf-8"))

    aesgcm = AESGCM(aes_key)
    try:
        raw_private = aesgcm.decrypt(nonce, ciphertext, None)
    except Exception:
        raise ValueError("Contraseña incorrecta o keystore corrupto.")

    return Ed25519PrivateKey.from_private_bytes(raw_private)


# ---------------------------------------------------------------------------
# API pública del módulo
# ---------------------------------------------------------------------------

class OjoajuIdentity:
    """
    Representa la identidad local cargada en memoria de forma segura.

    La clave privada reside en memoria solo durante la sesión activa.
    No se escribe nunca en texto plano al disco.
    """

    def __init__(self, private_key: Ed25519PrivateKey):
        self._private_key = private_key
        public_key = private_key.public_key()
        self._public_key_bytes: bytes = public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        self.did: str = _derive_did(self._public_key_bytes)
        self.public_key_hex: str = self._public_key_bytes.hex()

    def sign(self, data: bytes) -> bytes:
        """
        Firma un mensaje arbitrario con la clave privada Ed25519.

        Args:
            data: Bytes a firmar (normalmente el version_id en hex decoded).

        Returns:
            Firma en bytes (64 bytes).
        """
        return self._private_key.sign(data)

    def sign_hex(self, data: bytes) -> str:
        """Firma y retorna la firma como string hexadecimal."""
        return self.sign(data).hex()

    @property
    def public_key_bytes(self) -> bytes:
        return self._public_key_bytes


def generate_identity(password: str, data_dir: Path) -> OjoajuIdentity:
    """
    Genera una nueva identidad criptográfica Ed25519 para el usuario.

    Crea en `data_dir`:
      - identity.json   → DID público y clave pública en hex
      - keystore.enc    → Clave privada cifrada (AES-256-GCM + Scrypt)

    Args:
        password:  Contraseña maestra del usuario (nunca se persiste).
        data_dir:  Directorio donde se guardarán los archivos de identidad.

    Returns:
        OjoajuIdentity con la sesión activa.

    Raises:
        FileExistsError: Si ya existe una identidad en data_dir.
    """
    identity_path = data_dir / IDENTITY_FILENAME
    keystore_path = data_dir / KEYSTORE_FILENAME

    if identity_path.exists() or keystore_path.exists():
        raise FileExistsError(
            f"Ya existe una identidad en '{data_dir}'. "
            "Usá load_identity() para cargarla, o eliminá los archivos manualmente para generar una nueva."
        )

    data_dir.mkdir(parents=True, exist_ok=True)

    # 1. Generar par de claves Ed25519
    private_key = Ed25519PrivateKey.generate()
    identity = OjoajuIdentity(private_key)

    # 2. Cifrar y persistir la clave privada
    keystore = _encrypt_private_key(private_key, password)
    keystore_path.write_text(json.dumps(keystore, indent=2), encoding="utf-8")

    # 3. Escribir el archivo de identidad pública (nunca contiene datos sensibles)
    identity_data = {
        "did": identity.did,
        "public_key_hex": identity.public_key_hex,
        "keystore_file": KEYSTORE_FILENAME,
    }
    identity_path.write_text(json.dumps(identity_data, indent=2), encoding="utf-8")

    print(f"✅ Identidad generada exitosamente.")
    print(f"   DID:         {identity.did}")
    print(f"   Clave pública: {identity.public_key_hex[:16]}...{identity.public_key_hex[-8:]}")
    print(f"   Archivos guardados en: {data_dir.resolve()}")

    return identity


def load_identity(password: str, data_dir: Path) -> OjoajuIdentity:
    """
    Carga y descifra la identidad existente desde el directorio local.

    Args:
        password:  Contraseña maestra del usuario.
        data_dir:  Directorio donde residen identity.json y keystore.enc.

    Returns:
        OjoajuIdentity con la sesión activa.

    Raises:
        FileNotFoundError: Si no se encuentran los archivos de identidad.
        ValueError: Si la contraseña es incorrecta.
    """
    identity_path = data_dir / IDENTITY_FILENAME
    keystore_path = data_dir / KEYSTORE_FILENAME

    if not identity_path.exists():
        raise FileNotFoundError(f"No se encontró identity.json en '{data_dir}'.")
    if not keystore_path.exists():
        raise FileNotFoundError(f"No se encontró keystore.enc en '{data_dir}'.")

    keystore = json.loads(keystore_path.read_text(encoding="utf-8"))
    private_key = _decrypt_private_key(keystore, password)
    identity = OjoajuIdentity(private_key)

    # Verificación de integridad: el DID derivado debe coincidir con el guardado
    stored = json.loads(identity_path.read_text(encoding="utf-8"))
    if identity.did != stored["did"]:
        raise ValueError(
            "Inconsistencia crítica: el DID derivado no coincide con identity.json. "
            "El keystore puede estar corrupto."
        )

    return identity


def verify_signature(public_key_hex: str, data: bytes, signature_hex: str) -> bool:
    """
    Verifica una firma Ed25519 usando la clave pública en hex.

    Útil para que el nodo cloud valide firmas del cliente local sin
    depender de ningún objeto de sesión.

    Args:
        public_key_hex:  Clave pública del firmante en hexadecimal.
        data:            Datos originales que fueron firmados.
        signature_hex:   Firma en hexadecimal.

    Returns:
        True si la firma es válida, False en caso contrario.
    """
    try:
        pk_bytes = bytes.fromhex(public_key_hex)
        sig_bytes = bytes.fromhex(signature_hex)
        public_key = Ed25519PublicKey.from_public_bytes(pk_bytes)
        public_key.verify(sig_bytes, data)
        return True
    except Exception:
        return False
