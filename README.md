# rsa-sign

Sistema criptográfico RSA-OAEP y firma digital RSA-PSS implementado desde cero en Python 3.11+, sin dependencias externas ni librerías de caja negra en la lógica central (Proyecto 2, ELC107 Criptografía y Seguridad - Grupo D).

> **Rama `feat/benchmark` (Tarea 15):** Incluye el módulo de evaluación de rendimiento para claves RSA de **1024, 2048 y 3072 bits**, con pruebas unitarias, exportación en Markdown/JSON y tabla de resultados.

---

## Módulos del proyecto

- `src/sha256.py`: SHA-256 según FIPS 180-4 (`sha256`, `sha256_hex`).
- `src/mathcore.py`: aritmética modular (`gcd`, `egcd`, `modinv`, `modexp` por cuadrar y multiplicar).
- `src/primes.py`: criba de primos pequeños, test de primalidad Miller-Rabin (`is_probable_prime`) y `generate_prime`.
- `src/rsa.py`: núcleo RSA (`generate_keypair`, `encrypt`, `decrypt`, `encrypt_oaep`, `decrypt_oaep`, `sign`, `verify`, guardar/cargar claves).
- `src/oaep.py`: función de máscara `mgf1` y relleno `oaep_encode` / `oaep_decode` (RFC 8017).
- `src/pss.py`: relleno probabilístico `emsa_pss_encode` y verificación en tiempo constante `emsa_pss_verify` (RFC 8017).
- `src/attacks.py`: demostración de ataques (`fermat_factor`, `fermat_attack_rsa`, `corrupt_bit`).
- `src/cli.py` / `cli.py`: interfaz por línea de comandos.
- `src/gui.py` / `gui.py`: interfaz gráfica Tkinter con 5 pestañas.
- `src/benchmark.py` / `benchmark.py`: **Tarea 15 — Benchmark de rendimiento RSA (1024, 2048 y 3072 bits)**.

---

## Tarea 15: Benchmark RSA (1024, 2048 y 3072 bits)

**Autor:** Marcos Lehonti Guzmán Montalván

El módulo `src/benchmark.py` (ejecutable mediante `benchmark.py`) mide con precisión de alta resolución (`time.perf_counter`) las 5 operaciones críticas del sistema RSA:

1. **Generación de claves (`generate_keypair`):** búsqueda de primos $p$ y $q$ con Miller-Rabin (40 rondas) y cálculo de $n, e, d$.
2. **Cifrado OAEP (`encrypt_oaep`):** relleno OAEP-SHA256 + exponenciación pública ($e = 65537$).
3. **Descifrado OAEP (`decrypt_oaep`):** exponenciación privada con $d$ + decodificación OAEP.
4. **Firma PSS (`sign`):** hash SHA-256 + relleno probabilístico EMSA-PSS + exponenciación privada.
5. **Verificación PSS (`verify`):** exponenciación pública + verificación en tiempo constante (XOR acumulado).

Para cada operación y tamaño de clave calcula **media**, **desviación estándar**, **mínimo**, **máximo**, **operaciones por segundo ($\text{op/s}$)** y **factor de escalamiento** entre 1024 y 3072 bits.

### Cómo ejecutar el benchmark

Desde la raíz del proyecto:

```bash
# Ejecución estándar (1024, 2048 y 3072 bits con iteraciones automáticas: 5, 3 y 2)
python benchmark.py

# Personalizar tamaños, número de iteraciones y mostrar tabla Markdown en consola
python benchmark.py --bits 1024 2048 3072 --iterations 3 --markdown

# Guardar tabla Markdown y datos estructurados en JSON
python benchmark.py --output-md BENCHMARK_RESULTADOS.md --output-json resultados.json
```

Opciones disponibles:
- `--bits`: tamaños de clave en bits a evaluar (por defecto: `1024 2048 3072`).
- `--iterations`: número fijo de repeticiones para todos los tamaños (por defecto automático según tamaño).
- `--markdown`: imprime la tabla en formato Markdown lista para el informe.
- `--output-md`: guarda la tabla y el análisis en un archivo `.md`.
- `--output-json`: exporta todas las métricas estadísticas en formato JSON.
- `--quiet`: oculta los mensajes de progreso durante la ejecución.

### Resultados obtenidos

Los resultados completos medidos en ejecución real se encuentran documentados en [BENCHMARK_RESULTADOS.md](BENCHMARK_RESULTADOS.md):

| Operación | 1024 bits (Media ± Std) | 2048 bits (Media ± Std) | 3072 bits (Media ± Std) | Factor (3072b / 1024b) |
| :--- | :---: | :---: | :---: | :---: |
| **Generación Claves** | 173.382 ms ± 56.038 ms | 2.357 s ± 639.798 ms | 2.659 s ± 993.546 ms | **15.33x** |
| **Cifrado OAEP** | 1.124 ms ± 48.03 us | 2.056 ms ± 57.68 us | 3.679 ms ± 957.01 us | **3.27x** |
| **Descifrado OAEP** | 6.271 ms ± 47.90 us | 33.193 ms ± 52.55 us | 105.160 ms ± 5.996 ms | **16.77x** |
| **Firma PSS** | 6.276 ms ± 114.57 us | 32.716 ms ± 218.43 us | 99.500 ms ± 435.65 us | **15.85x** |
| **Verificación PSS** | 1.068 ms ± 13.95 us | 1.727 ms ± 28.75 us | 2.615 ms ± 21.88 us | **2.45x** |

---

## Uso rápido de CLI y GUI

```bash
# Interfaz gráfica (5 pestañas)
python gui.py

# Ayuda de la interfaz por línea de comandos
python cli.py --help
```

---

## Reglas

- No se usan `hashlib`, `cryptography`, `pycryptodome`, `sympy`, ni `pow` de 3 argumentos en `src/`.
- `hashlib` y `pow(a, b, n)` solo aparecen en `tests/` como referencia.
- La aleatoriedad proviene de `secrets` / `os.urandom`, nunca de `random`.

---

## Ejecutar pruebas

Desde la raíz del proyecto:

```bash
# Toda la suite de pruebas (incluye tests/test_benchmark.py)
python -m unittest discover -s tests -v

# Solo pruebas del módulo de benchmark
python -m unittest tests/test_benchmark.py -v
```
