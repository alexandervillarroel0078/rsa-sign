"""Tests de los botones de archivo de la GUI (cifrar, descifrar, firmar, verificar)."""

import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from src.rsa import (generate_keypair, encrypt_file_blocks, decrypt_file_blocks,
                     sign_hash, verify_hash)
from src.sha256 import sha256, sha256_file


class TestGuiArchivos(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.pub, cls.priv = generate_keypair(1024)

    def setUp(self):
        try:
            import tkinter as tk
            self.root = tk.Tk()
        except Exception as e:  # sin entorno grafico (p. ej. CI sin display)
            self.skipTest(f"Tkinter no disponible: {e}")
        self.root.withdraw()
        from src import gui
        self.gui = gui
        self.app = gui.RSAGuiApp(self.root)
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self):
        self.root.destroy()
        self._tmp.cleanup()

    def _ejecutar(self, handler, boton, abrir, guardar):
        """
        Llama al handler con los dialogos simulados y espera a que el hilo termine.
        'abrir' puede ser una lista si el handler abre varios archivos seguidos.
        """
        mb = self.gui.messagebox
        abrir_kw = {"side_effect": abrir} if isinstance(abrir, list) else {"return_value": abrir}
        with mock.patch.object(self.gui.filedialog, "askopenfilename", **abrir_kw), \
             mock.patch.object(self.gui.filedialog, "asksaveasfilename", return_value=guardar), \
             mock.patch.object(mb, "showinfo") as info, \
             mock.patch.object(mb, "showerror") as error, \
             mock.patch.object(mb, "showwarning") as aviso:
            handler()
            limite = time.time() + 30
            while boton.instate(["disabled"]) and time.time() < limite:
                self.root.update()
                time.sleep(0.01)
            self.root.update()
        return info, error, aviso

    # ---------------------------------------------------------------- Fase 1
    def test_cifrar_archivo_sin_clave(self):
        info, error, aviso = self._ejecutar(self.app._cifrar_archivo, self.app.btn_enc_file, "x", "y")
        aviso.assert_called_once_with("Atencion", self.gui.SIN_CLAVE)
        info.assert_not_called()

    def test_cifrar_archivo_ida_y_vuelta(self):
        self.app.current_pub = self.pub
        original = bytes(range(256)) * 3          # varios bloques, binario
        entrada = self.tmp / "datos.bin"
        salida = self.tmp / "datos.bin.enc"
        entrada.write_bytes(original)

        info, error, aviso = self._ejecutar(self.app._cifrar_archivo, self.app.btn_enc_file,
                                            str(entrada), str(salida))
        error.assert_not_called()
        info.assert_called_once()
        self.assertEqual(decrypt_file_blocks(salida.read_bytes(), self.priv), original)

    def test_cifrar_archivo_misma_ruta(self):
        self.app.current_pub = self.pub
        entrada = self.tmp / "datos.bin"
        entrada.write_bytes(b"hola")
        info, error, aviso = self._ejecutar(self.app._cifrar_archivo, self.app.btn_enc_file,
                                            str(entrada), str(entrada))
        aviso.assert_called_once()
        self.assertEqual(entrada.read_bytes(), b"hola")

    def test_cifrar_archivo_inexistente_muestra_error(self):
        self.app.current_pub = self.pub
        info, error, aviso = self._ejecutar(self.app._cifrar_archivo, self.app.btn_enc_file,
                                            str(self.tmp / "no_existe.bin"), str(self.tmp / "s.enc"))
        error.assert_called_once()
        info.assert_not_called()

    # ---------------------------------------------------------------- Fase 2
    def test_descifrar_archivo_sin_clave(self):
        info, error, aviso = self._ejecutar(self.app._descifrar_archivo, self.app.btn_dec_file, "x", "y")
        aviso.assert_called_once_with("Atencion", self.gui.SIN_CLAVE)
        info.assert_not_called()

    def test_descifrar_archivo_ida_y_vuelta(self):
        self.app.current_priv = self.priv
        original = b"Contenido secreto\n" * 50
        cifrado = self.tmp / "datos.txt.enc"
        salida = self.tmp / "recuperado.txt"
        cifrado.write_bytes(encrypt_file_blocks(original, self.pub))

        info, error, aviso = self._ejecutar(self.app._descifrar_archivo, self.app.btn_dec_file,
                                            str(cifrado), str(salida))
        error.assert_not_called()
        info.assert_called_once()
        self.assertEqual(salida.read_bytes(), original)

    def test_descifrar_archivo_alterado_mensaje_fijo(self):
        self.app.current_priv = self.priv
        datos = bytearray(encrypt_file_blocks(b"hola mundo", self.pub))
        datos[-1] ^= 1                              # altera 1 bit del ultimo bloque
        cifrado = self.tmp / "alterado.enc"
        salida = self.tmp / "salida.txt"
        cifrado.write_bytes(bytes(datos))

        info, error, aviso = self._ejecutar(self.app._descifrar_archivo, self.app.btn_dec_file,
                                            str(cifrado), str(salida))
        error.assert_called_once_with("Error de Descifrado", "decryption error")
        info.assert_not_called()
        self.assertFalse(salida.exists())          # no se escribe nada si falla

    # ---------------------------------------------------------------- Fase 3
    def test_firmar_archivo_sin_clave(self):
        info, error, aviso = self._ejecutar(self.app._firmar_archivo, self.app.btn_sign_file, "x", "y")
        aviso.assert_called_once_with("Atencion", self.gui.SIN_CLAVE)
        info.assert_not_called()

    def test_firmar_archivo_sig_hex_valida(self):
        self.app.current_priv = self.priv
        documento = self.tmp / "contrato.pdf"
        firma_ruta = self.tmp / "contrato.pdf.sig"
        documento.write_bytes(b"%PDF-1.4 contenido de prueba" * 100)

        info, error, aviso = self._ejecutar(self.app._firmar_archivo, self.app.btn_sign_file,
                                            str(documento), str(firma_ruta))
        error.assert_not_called()
        info.assert_called_once()
        # El .sig es texto hexadecimal, el mismo formato que 'cli.py sign --out'.
        firma = bytes.fromhex(firma_ruta.read_text(encoding="utf-8"))
        self.assertTrue(verify_hash(sha256_file(documento), firma, self.pub))
        self.assertFalse(verify_hash(sha256(b"otro documento"), firma, self.pub))

    def test_firmar_archivo_inexistente_muestra_error(self):
        self.app.current_priv = self.priv
        firma_ruta = self.tmp / "x.sig"
        info, error, aviso = self._ejecutar(self.app._firmar_archivo, self.app.btn_sign_file,
                                            str(self.tmp / "no_existe.bin"), str(firma_ruta))
        error.assert_called_once()
        info.assert_not_called()
        self.assertFalse(firma_ruta.exists())

    # ---------------------------------------------------------------- Fase 4
    def _documento_firmado(self):
        """Crea un documento y su .sig hexadecimal (formato de 'cli.py sign --out')."""
        documento = self.tmp / "informe.txt"
        firma_ruta = self.tmp / "informe.txt.sig"
        documento.write_bytes(b"Informe final del proyecto\n" * 200)
        firma = sign_hash(sha256_file(documento), self.priv)
        firma_ruta.write_text(firma.hex(), encoding="utf-8")
        return documento, firma_ruta

    def _verificar(self, documento, firma_ruta):
        return self._ejecutar(self.app._verificar_archivo, self.app.btn_ver_file,
                              [str(documento), str(firma_ruta)], None)

    def test_verificar_archivo_sin_clave(self):
        info, error, aviso = self._ejecutar(self.app._verificar_archivo, self.app.btn_ver_file, "x", None)
        aviso.assert_called_once_with("Atencion", self.gui.SIN_CLAVE)
        info.assert_not_called()

    def test_verificar_archivo_valido(self):
        self.app.current_pub = self.pub
        info, error, aviso = self._verificar(*self._documento_firmado())
        error.assert_not_called()
        info.assert_called_once()
        self.assertIn("EXITOSA", info.call_args[0][1])

    def test_verificar_archivo_alterado(self):
        self.app.current_pub = self.pub
        documento, firma_ruta = self._documento_firmado()
        documento.write_bytes(documento.read_bytes() + b"!")   # se adultera el archivo
        info, error, aviso = self._verificar(documento, firma_ruta)
        info.assert_not_called()
        error.assert_called_once()
        self.assertEqual(error.call_args[0][0], "Resultado")
        self.assertIn("FALLIDA", error.call_args[0][1])

    def test_verificar_archivo_sig_no_hex(self):
        self.app.current_pub = self.pub
        documento, firma_ruta = self._documento_firmado()
        firma_ruta.write_text("esto no es hexadecimal", encoding="utf-8")
        info, error, aviso = self._verificar(documento, firma_ruta)
        info.assert_not_called()
        error.assert_called_once()
        self.assertIn("FALLIDA", error.call_args[0][1])


if __name__ == "__main__":
    unittest.main()
