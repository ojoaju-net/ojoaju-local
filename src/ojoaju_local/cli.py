"""
ojoaju-local :: cli.py
=======================
Interfaz de línea de comandos para el cliente local de Ojoaju.

Comandos disponibles:
  ojoaju-local identity init      → Genera nueva identidad criptográfica
  ojoaju-local identity info      → Muestra el DID y clave pública
  ojoaju-local identity pair      → Empareja este cliente con un nodo cloud
"""

from __future__ import annotations

import getpass
import json
import sys
import hashlib
import datetime
from pathlib import Path

import click
import httpx

from ojoaju_local.crypto_identity import (
    generate_identity,
    load_identity,
    OjoajuIdentity,
)

DEFAULT_DATA_DIR = Path.home() / ".ojoaju" / "local"


# ---------------------------------------------------------------------------
# Grupo raíz de comandos
# ---------------------------------------------------------------------------

@click.group()
def cli():
    """Ojoaju Local — Cliente soberano de identidad y conocimiento."""
    pass


# ---------------------------------------------------------------------------
# Subgrupo: identity
# ---------------------------------------------------------------------------

@cli.group()
def identity():
    """Gestión de identidad criptográfica soberana."""
    pass


@identity.command("init")
@click.option(
    "--data-dir",
    default=str(DEFAULT_DATA_DIR),
    show_default=True,
    help="Directorio donde se guardarán los archivos de identidad.",
)
def identity_init(data_dir: str):
    """
    Genera una nueva identidad Ed25519.

    La clave privada se cifra con AES-256-GCM usando tu contraseña maestra.
    NUNCA se guarda en texto plano.
    """
    data_path = Path(data_dir)

    click.echo("\n🔐 Inicialización de identidad soberana Ojoaju\n")
    click.echo("Tu clave privada será cifrada con AES-256-GCM.")
    click.echo("Elegí una contraseña maestra fuerte. Si la perdés, NO hay recuperación.\n")

    password = getpass.getpass("Contraseña maestra: ")
    confirm = getpass.getpass("Confirmar contraseña: ")

    if password != confirm:
        click.echo("❌ Las contraseñas no coinciden.", err=True)
        sys.exit(1)

    if len(password) < 12:
        click.echo("❌ La contraseña debe tener al menos 12 caracteres.", err=True)
        sys.exit(1)

    try:
        click.echo("\n⏳ Generando claves (esto puede tardar unos segundos por Scrypt)...")
        generate_identity(password, data_path)
        click.echo("\n✅ Identidad lista. Guardá tu contraseña en un lugar seguro.")
    except FileExistsError as e:
        click.echo(f"❌ {e}", err=True)
        sys.exit(1)


@identity.command("info")
@click.option("--data-dir", default=str(DEFAULT_DATA_DIR), show_default=True)
def identity_info(data_dir: str):
    """Muestra el DID y la clave pública de esta identidad local."""
    data_path = Path(data_dir)
    identity_file = data_path / "identity.json"

    if not identity_file.exists():
        click.echo("❌ No se encontró identidad local. Ejecutá 'identity init' primero.", err=True)
        sys.exit(1)

    data = json.loads(identity_file.read_text(encoding="utf-8"))
    click.echo(f"\n🪪 Identidad Ojoaju")
    click.echo(f"   DID:         {data['did']}")
    click.echo(f"   Clave pública: {data['public_key_hex']}")


@identity.command("pair")
@click.option("--node-url", required=True, help="URL base del nodo cloud. Ej: https://mi-nodo.ejemplo.com")
@click.option("--pairing-token", required=True, help="Token de emparejamiento mostrado en los logs del nodo.")
@click.option("--data-dir", default=str(DEFAULT_DATA_DIR), show_default=True)
def identity_pair(node_url: str, pairing_token: str, data_dir: str):
    """
    Empareja este cliente local con un nodo cloud Ojoaju.

    El nodo debe estar en estado 'huérfano' (primera ejecución).
    El pairing_token se muestra en los logs de arranque del nodo.
    """
    data_path = Path(data_dir)

    password = getpass.getpass("Contraseña maestra para firmar: ")

    try:
        identity = load_identity(password, data_path)
    except FileNotFoundError:
        click.echo("❌ No se encontró identidad local. Ejecutá 'identity init' primero.", err=True)
        sys.exit(1)
    except ValueError as e:
        click.echo(f"❌ {e}", err=True)
        sys.exit(1)

    # Construir payload de pairing según spec Tarea 1.2
    timestamp = datetime.datetime.utcnow().isoformat() + "Z"

    # La firma es sobre el timestamp en bytes (según spec BACKLOG Tarea 1.2)
    signature_hex = identity.sign_hex(timestamp.encode("utf-8"))

    payload = {
        "pairing_token": pairing_token,
        "node_id": identity.did,
        "public_key_hex": identity.public_key_hex,
        "timestamp": timestamp,
        "signature": signature_hex,
    }

    endpoint = node_url.rstrip("/") + "/api/v1/auth/pair"
    click.echo(f"\n📡 Enviando solicitud de emparejamiento a {endpoint}...")

    try:
        response = httpx.post(endpoint, json=payload, timeout=10.0)
        if response.status_code == 200:
            click.echo("✅ ¡Emparejamiento exitoso! El nodo ahora está blindado a tu identidad.")
            click.echo(f"   Respuesta del nodo: {response.json()}")
        elif response.status_code == 401:
            click.echo("❌ Token de emparejamiento inválido o expirado.", err=True)
        elif response.status_code == 403:
            click.echo("❌ El nodo ya está blindado a otra identidad.", err=True)
        else:
            click.echo(f"❌ Error inesperado: {response.status_code} — {response.text}", err=True)
    except httpx.ConnectError:
        click.echo(f"❌ No se pudo conectar a {endpoint}. Verificá la URL y que el nodo esté activo.", err=True)
        sys.exit(1)
