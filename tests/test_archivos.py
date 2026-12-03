"""Pruebas del cifrado de archivos por bloques (encrypt_file_blocks / decrypt_file_blocks)."""

import contextlib
import io
import secrets
import tempfile
import unittest
from pathlib import Path

from src import cli
from src.oaep import DECRYPTION_ERROR
from src.rsa import (
    TAM_CABECERA,
    decrypt_file_blocks,
    encrypt_file_blocks,
    generate_keypair,
    save_private_key,
    save_public_key,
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


def _cli(*argv):
    """Ejecuta la CLI en el mismo proceso; devuelve (codigo de salida, texto impreso)."""
    salida = io.StringIO()
    with contextlib.redirect_stdout(salida):
        codigo = cli.main(list(argv))
    return codigo, salida.getvalue()


class TestCliArchivos(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.d = Path(cls._tmp.name)
        pub, priv = generate_keypair(2048)
        cls.pub = str(cls.d / "pub.json")
        cls.priv = str(cls.d / "priv.json")
        save_public_key(pub, cls.pub)
        save_private_key(priv, cls.priv, insecure_plain=True)  # sin contrasena: solo tests

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    def _cifrar_y_descifrar(self, nombre: str, data: bytes):
        original = self.d / nombre
        original.write_bytes(data)
        enc, dec = self.d / (nombre + ".enc"), self.d / (nombre + ".dec")
        codigo, txt_enc = _cli("encrypt-file", "--key", self.pub, "--in", str(original), "--out", str(enc))
        self.assertEqual(codigo, 0, txt_enc)
        codigo, txt_dec = _cli("decrypt-file", "--key", self.priv, "--in", str(enc), "--out", str(dec))
        self.assertEqual(codigo, 0, txt_dec)
        self.assertEqual(dec.read_bytes(), data)
        return txt_enc, txt_dec

    def test_binario_ida_y_vuelta_con_progreso(self):
        data = b"\x00\x00PDF" + secrets.token_bytes(1000)  # 1005 bytes -> 6 bloques
        txt_enc, txt_dec = self._cifrar_y_descifrar("doc.bin", data)
        for txt in (txt_enc, txt_dec):
            self.assertIn("Bloque 6 de 6", txt)
            self.assertIn("Tiempo total:", txt)

    def test_archivo_vacio(self):
        self._cifrar_y_descifrar("vacio.bin", b"")

    def test_archivo_alterado_da_error_y_no_escribe_salida(self):
        original = self.d / "a.bin"
        original.write_bytes(secrets.token_bytes(500))
        enc, dec = self.d / "a.enc", self.d / "a.dec"
        _cli("encrypt-file", "--key", self.pub, "--in", str(original), "--out", str(enc))
        datos = bytearray(enc.read_bytes())
        datos[-1] ^= 0x01
        enc.write_bytes(bytes(datos))
        codigo, txt = _cli("decrypt-file", "--key", self.priv, "--in", str(enc), "--out", str(dec))
        self.assertEqual(codigo, 1)
        self.assertIn("decryption error", txt)
        self.assertFalse(dec.exists())

    def test_errores_sin_traceback(self):
        casos = [
            ("encrypt-file", "--key", self.pub, "--in", str(self.d / "no_existe"), "--out", str(self.d / "x")),
            ("encrypt-file", "--key", self.pub, "--in", self.pub, "--out", self.pub),
            ("decrypt-file", "--key", self.priv, "--in", self.pub, "--out", str(self.d / "y")),
        ]
        for argv in casos:
            with self.subTest(argv=argv[0:1] + argv[3:5]):
                codigo, txt = _cli(*argv)
                self.assertEqual(codigo, 1, txt)
                self.assertIn("[-]", txt)
                self.assertNotIn("Traceback", txt)

    # --- corrupt-file -----------------------------------------------------
    def _cifrar(self, nombre: str, tam: int) -> Path:
        original = self.d / nombre
        original.write_bytes(secrets.token_bytes(tam))
        enc = self.d / (nombre + ".enc")
        codigo, txt = _cli("encrypt-file", "--key", self.pub, "--in", str(original), "--out", str(enc))
        self.assertEqual(codigo, 0, txt)
        return enc

    def test_corrupt_file_altera_exactamente_un_bit(self):
        enc = self._cifrar("u.bin", 300)
        alt = self.d / "u.alt"
        codigo, txt = _cli("corrupt-file", "--in", str(enc), "--out", str(alt), "--bit", "100")
        self.assertEqual(codigo, 0, txt)
        a, b = enc.read_bytes(), alt.read_bytes()
        self.assertEqual(len(a), len(b))
        bits_distintos = sum(bin(x ^ y).count("1") for x, y in zip(a, b))
        self.assertEqual(bits_distintos, 1)
        self.assertEqual(a[12] ^ b[12], 1 << 4)  # bit 100 = byte 12, bit 4

    def test_cifrado_alterado_no_descifra(self):
        enc = self._cifrar("c.bin", 500)
        # bit 3 -> cabecera; 8*8 + 80 -> bloque 0; ultimo bit -> ultimo bloque
        for bit in (3, 8 * TAM_CABECERA + 80, 8 * enc.stat().st_size - 1):
            with self.subTest(bit=bit):
                alt, dec = self.d / f"c{bit}.alt", self.d / f"c{bit}.dec"
                codigo, _ = _cli("corrupt-file", "--in", str(enc), "--out", str(alt), "--bit", str(bit))
                self.assertEqual(codigo, 0)
                codigo, txt = _cli("decrypt-file", "--key", self.priv, "--in", str(alt), "--out", str(dec))
                self.assertEqual(codigo, 1, txt)
                self.assertIn("decryption error", txt)
                self.assertFalse(dec.exists())

    def test_archivo_firmado_alterado_no_verifica(self):
        original = self.d / "contrato.bin"
        original.write_bytes(secrets.token_bytes(2000))
        sig, alt = self.d / "contrato.sig", self.d / "contrato.alt"
        self.assertEqual(_cli("sign", "--key", self.priv, "--file", str(original), "--out", str(sig))[0], 0)
        self.assertEqual(_cli("verify", "--key", self.pub, "--file", str(original), "--sig-file", str(sig))[0], 0)
        self.assertEqual(_cli("corrupt-file", "--in", str(original), "--out", str(alt), "--bit", "7")[0], 0)
        codigo, txt = _cli("verify", "--key", self.pub, "--file", str(alt), "--sig-file", str(sig))
        self.assertEqual(codigo, 1)
        self.assertIn("FALLIDA", txt)

    def test_corrupt_file_errores(self):
        vacio = self.d / "vacio_corr.bin"
        vacio.write_bytes(b"")
        corto = self.d / "corto.bin"
        corto.write_bytes(b"ab")  # 16 bits: 0..15
        salida = str(self.d / "z.alt")
        casos = [
            ("--in", str(vacio), "--out", salida),
            ("--in", str(corto), "--out", salida, "--bit", "16"),
            ("--in", str(corto), "--out", salida, "--bit", "-1"),
            ("--in", str(corto), "--out", str(corto)),
            ("--in", str(self.d / "no_existe"), "--out", salida),
        ]
        for argv in casos:
            with self.subTest(argv=argv):
                codigo, txt = _cli("corrupt-file", *argv)
                self.assertEqual(codigo, 1, txt)
                self.assertNotIn("Traceback", txt)
        self.assertEqual(corto.read_bytes(), b"ab")


if __name__ == "__main__":
    unittest.main()
