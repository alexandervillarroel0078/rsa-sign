"""Tests de los botones de archivo de la GUI (cifrar, descifrar, firmar, verificar)."""

import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from src.rsa import generate_keypair, decrypt_file_blocks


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
        """Llama al handler con los dialogos simulados y espera a que el hilo termine."""
        mb = self.gui.messagebox
        with mock.patch.object(self.gui.filedialog, "askopenfilename", return_value=abrir), \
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


if __name__ == "__main__":
    unittest.main()
