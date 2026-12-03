# Changelog — RSA-Sign

Todos los cambios notables de este proyecto se documentan aquí.
Formato basado en [Keep a Changelog](https://keepachangelog.com/).

## [1.2.0] — 2026-12-03

### Añadido
- Cifrado y descifrado de archivos por bloques OAEP (CLI y GUI).
- Comando `corrupt-file` para pruebas de ataque de un bit.
- Botones "Cifrar archivo...", "Descifrar archivo...", "Firmar archivo..." y
  "Verificar archivo..." en la GUI.

### Cambiado
- README y MANUAL_DESPLIEGUE actualizados con la nueva interfaz de archivos.
- AUTORES simplificado a los 4 integrantes activos del Grupo D.

## [1.1.0] — 2026-11-24

### Añadido
- CRT con recombinación de Garner y blinding en la operación privada.
- Cifrado de la clave privada en disco con PBKDF2-HMAC-SHA256 y encrypt-then-MAC.
- Validación Zero-Trust de claves públicas (n impar, e impar con 3 ≤ e < n).
- OAEP sin oráculo de relleno (mensaje único de error).
- CLI (`cli.py`) y GUI (`gui.py`).
- Benchmark automático a 1024, 2048 y 3072 bits.

## [1.0.0] — 2026-11-23

### Añadido
- SHA-256 según FIPS 180-4.
- Aritmética modular: gcd, egcd, modinv, modexp.
- Generación de primos con Miller-Rabin (40 rondas).
- RSA con OAEP-SHA256 para cifrado y PSS-SHA256 para firma.
- 199 tests automáticos.