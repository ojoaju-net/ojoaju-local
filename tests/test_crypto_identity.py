"""
Tests para ojoaju-local :: crypto_identity.py

Ejecutar con: pytest tests/ -v
"""

import json
import pytest
from pathlib import Path
from unittest.mock import patch

# Parchear Scrypt N durante tests para que no tarde 10 segundos
import ojoaju_local.crypto_identity as ci
ci.SCRYPT_N = 2**14  # Reducir para tests


from ojoaju_local.crypto_identity import (
    generate_identity,
    load_identity,
    verify_signature,
    _base58_encode,
    _derive_did,
    DID_PREFIX,
)


PASSWORD = "mi-contraseña-segura-para-tests"


class TestBase58:
    def test_encode_known_value(self):
        # SHA256("") → e3b0c44298fc1c149afb... → Base58 determinista
        result = _base58_encode(b"\x00\x01\x02")
        assert isinstance(result, str)
        assert len(result) > 0

    def test_leading_zeros(self):
        # Bytes con ceros al inicio deben producir '1' al inicio en Base58
        result = _base58_encode(b"\x00\x00\x01")
        assert result.startswith("11")


class TestDIDDerivation:
    def test_did_format(self):
        pk_bytes = bytes(32)  # 32 bytes de ceros como ejemplo
        did = _derive_did(pk_bytes)
        assert did.startswith(DID_PREFIX)
        suffix = did[len(DID_PREFIX):]
        assert len(suffix) > 0

    def test_did_deterministic(self):
        pk_bytes = b"\xab" * 32
        assert _derive_did(pk_bytes) == _derive_did(pk_bytes)

    def test_different_keys_different_did(self):
        pk1 = b"\xab" * 32
        pk2 = b"\xcd" * 32
        assert _derive_did(pk1) != _derive_did(pk2)


class TestGenerateIdentity:
    def test_creates_files(self, tmp_path):
        identity = generate_identity(PASSWORD, tmp_path)
        assert (tmp_path / "identity.json").exists()
        assert (tmp_path / "keystore.enc").exists()

    def test_identity_json_structure(self, tmp_path):
        identity = generate_identity(PASSWORD, tmp_path)
        data = json.loads((tmp_path / "identity.json").read_text())
        assert "did" in data
        assert "public_key_hex" in data
        assert data["did"].startswith(DID_PREFIX)
        assert len(data["public_key_hex"]) == 64  # 32 bytes en hex

    def test_private_key_not_in_identity_json(self, tmp_path):
        generate_identity(PASSWORD, tmp_path)
        content = (tmp_path / "identity.json").read_text()
        # Asegurarse de que ningún dato privado esté en texto plano
        assert "private" not in content.lower()
        assert "secret" not in content.lower()

    def test_raises_if_already_exists(self, tmp_path):
        generate_identity(PASSWORD, tmp_path)
        with pytest.raises(FileExistsError):
            generate_identity(PASSWORD, tmp_path)

    def test_did_matches_derived(self, tmp_path):
        identity = generate_identity(PASSWORD, tmp_path)
        from ojoaju_local.crypto_identity import _derive_did
        import hashlib
        pk_bytes = bytes.fromhex(identity.public_key_hex)
        expected_did = _derive_did(pk_bytes)
        assert identity.did == expected_did


class TestLoadIdentity:
    def test_roundtrip(self, tmp_path):
        original = generate_identity(PASSWORD, tmp_path)
        loaded = load_identity(PASSWORD, tmp_path)
        assert original.did == loaded.did
        assert original.public_key_hex == loaded.public_key_hex

    def test_wrong_password_raises(self, tmp_path):
        generate_identity(PASSWORD, tmp_path)
        with pytest.raises(ValueError, match="Contraseña incorrecta"):
            load_identity("contraseña-incorrecta-123", tmp_path)

    def test_missing_files_raises(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            load_identity(PASSWORD, tmp_path)


class TestSignatures:
    def test_sign_and_verify(self, tmp_path):
        identity = generate_identity(PASSWORD, tmp_path)
        data = b"timestamp:2026-06-20T23:05:00Z"
        sig_hex = identity.sign_hex(data)
        assert verify_signature(identity.public_key_hex, data, sig_hex)

    def test_tampered_data_fails_verification(self, tmp_path):
        identity = generate_identity(PASSWORD, tmp_path)
        data = b"datos-originales"
        sig_hex = identity.sign_hex(data)
        assert not verify_signature(identity.public_key_hex, b"datos-alterados", sig_hex)

    def test_wrong_key_fails_verification(self, tmp_path):
        identity = generate_identity(PASSWORD, tmp_path)
        other_dir = tmp_path / "other"
        other_identity = generate_identity(PASSWORD, other_dir)
        data = b"mensaje"
        sig_hex = identity.sign_hex(data)
        # Verificar con la clave pública del otro usuario debe fallar
        assert not verify_signature(other_identity.public_key_hex, data, sig_hex)

    def test_invalid_hex_returns_false(self, tmp_path):
        identity = generate_identity(PASSWORD, tmp_path)
        assert not verify_signature(identity.public_key_hex, b"data", "no-es-hex")
        assert not verify_signature("clave-invalida", b"data", "ff" * 64)
