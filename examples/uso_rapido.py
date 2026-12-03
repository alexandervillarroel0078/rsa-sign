"""
Ejemplo mínimo de uso de la API de RSA-Sign.

Muestra cómo generar un par de claves, cifrar con OAEP,
descifrar con la privada, firmar con PSS y verificar la firma.

Ejecutar desde la raíz del proyecto:

    python examples/uso_rapido.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.rsa import (
    generate_keypair,
    encrypt_oaep,
    decrypt_oaep,
    sign,
    verify,
)


def main() -> None:
    print("=== 1. Generar claves (1024 bits) ===")
    public, private = generate_keypair(1024)
    n, e = public
    print(f"n = {n.bit_length()} bits, e = {e}")

    print("\n=== 2. Cifrar con OAEP ===")
    msg = b"Ejemplo de uso de RSA-Sign"
    ct = encrypt_oaep(msg, public)
    print(f"criptograma = {len(ct)} bytes")

    print("\n=== 3. Descifrar con la privada ===")
    pt = decrypt_oaep(ct, private)
    print(f"recuperado = {pt!r}")
    assert pt == msg, "El round-trip fallo"

    print("\n=== 4. Firmar con PSS ===")
    firma = sign(msg, private)
    print(f"firma = {len(firma)} bytes")

    print("\n=== 5. Verificar ===")
    assert verify(msg, firma, public)
    assert not verify(b"mensaje alterado", firma, public)
    print("verificacion correcta: True, con mensaje alterado: False")

    print("\nListo. Todos los pasos completados correctamente.")


if __name__ == "__main__":
    main()