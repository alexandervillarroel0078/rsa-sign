"""Pruebas del cifrado de archivos por bloques (encrypt_file_blocks / decrypt_file_blocks)."""

import secrets
import unittest

from src.oaep import DECRYPTION_ERROR
from src.rsa import (
    TAM_CABECERA,
    decrypt_file_blocks,
    encrypt_file_blocks,
    generate_keypair,
)

K = 256           # bytes del modulo con 2048 bits
TAM_BLOQUE = 190  # k - 2*32 - 2


class TestArchivosPorBloques(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.pub, cls.priv = generate_keypair(2048)

    def _ida_y_vuelta(self, data: bytes, bloques_esperados: int) -> None:
        cifrado = encrypt_file_blocks(data, self.pub)
        self.assertEqual(len(cifrado), TAM_CABECERA + bloques_esperados * K)
        self.assertEqual(decrypt_file_blocks(cifrado, self.priv), data)

    def assertDecryptionError(self, cifrado: bytes) -> None:
        with self.assertRaisesRegex(ValueError, DECRYPTION_ERROR):
            decrypt_file_blocks(cifrado, self.priv)

    # --- Tamanos limite ---------------------------------------------------
    def test_archivo_vacio(self):
        self._ida_y_vuelta(b"", 0)

    def test_1_byte(self):
        self._ida_y_vuelta(b"\x7f", 1)

    def test_190_bytes_un_bloque(self):
        self._ida_y_vuelta(secrets.token_bytes(TAM_BLOQUE), 1)

    def test_191_bytes_dos_bloques(self):
        self._ida_y_vuelta(secrets.token_bytes(TAM_BLOQUE + 1), 2)

    def test_binario_con_ceros_al_inicio(self):
        data = b"\x00\x00\x00" + secrets.token_bytes(400) + b"\x00"
        self._ida_y_vuelta(data, 3)

    def test_100_kb(self):
        data = secrets.token_bytes(100 * 1024)
        self._ida_y_vuelta(data, (len(data) + TAM_BLOQUE - 1) // TAM_BLOQUE)

    # --- Propiedades ------------------------------------------------------
    def test_cabecera_guarda_longitud(self):
        cifrado = encrypt_file_blocks(b"x" * 500, self.pub)
        self.assertEqual(int.from_bytes(cifrado[:TAM_CABECERA], "big"), 500)

    def test_cifrado_aleatorio(self):
        data = b"mismo archivo"
        self.assertNotEqual(encrypt_file_blocks(data, self.pub), encrypt_file_blocks(data, self.pub))

    def test_progreso(self):
        llamadas = []
        cifrado = encrypt_file_blocks(b"a" * 400, self.pub, progreso=lambda i, n: llamadas.append((i, n)))
        self.assertEqual(llamadas, [(1, 3), (2, 3), (3, 3)])
        llamadas.clear()
        decrypt_file_blocks(cifrado, self.priv, progreso=lambda i, n: llamadas.append((i, n)))
        self.assertEqual(llamadas, [(1, 3), (2, 3), (3, 3)])

    # --- Manipulaciones: todas dan "decryption error" ----------------------
    def test_bloques_intercambiados(self):
        c = encrypt_file_blocks(secrets.token_bytes(400), self.pub)
        b0 = c[TAM_CABECERA:TAM_CABECERA + K]
        b1 = c[TAM_CABECERA + K:TAM_CABECERA + 2 * K]
        self.assertDecryptionError(c[:TAM_CABECERA] + b1 + b0 + c[TAM_CABECERA + 2 * K:])

    def test_bloque_duplicado(self):
        # 2 bloques; el atacante reemplaza el segundo por una copia del primero.
        c = encrypt_file_blocks(secrets.token_bytes(300), self.pub)
        b0 = c[TAM_CABECERA:TAM_CABECERA + K]
        self.assertDecryptionError(c[:TAM_CABECERA] + b0 + b0)

    def test_bloque_eliminado(self):
        c = encrypt_file_blocks(secrets.token_bytes(400), self.pub)
        self.assertDecryptionError(c[:-K])

    def test_cabecera_alterada_mismo_numero_de_bloques(self):
        # 400 -> 399 bytes sigue siendo 3 bloques: solo la etiqueta detecta el cambio.
        c = encrypt_file_blocks(secrets.token_bytes(400), self.pub)
        falsa = (399).to_bytes(TAM_CABECERA, "big")
        self.assertDecryptionError(falsa + c[TAM_CABECERA:])

    def test_un_bit_alterado_en_un_bloque(self):
        c = bytearray(encrypt_file_blocks(secrets.token_bytes(400), self.pub))
        c[TAM_CABECERA + K + 10] ^= 0x01
        self.assertDecryptionError(bytes(c))

    def test_longitudes_invalidas(self):
        c = encrypt_file_blocks(b"hola", self.pub)
        for malo in (b"", c[:TAM_CABECERA - 1], c[:-1], c + b"\x00"):
            with self.subTest(longitud=len(malo)):
                self.assertDecryptionError(malo)

    def test_clave_privada_de_otro(self):
        _, otra_priv = generate_keypair(2048)
        c = encrypt_file_blocks(b"secreto", self.pub)
        with self.assertRaisesRegex(ValueError, DECRYPTION_ERROR):
            decrypt_file_blocks(c, otra_priv)

    def test_tipos_invalidos(self):
        with self.assertRaises(TypeError):
            encrypt_file_blocks("texto", self.pub)
        with self.assertRaises(TypeError):
            decrypt_file_blocks("texto", self.priv)


if __name__ == "__main__":
    unittest.main()
