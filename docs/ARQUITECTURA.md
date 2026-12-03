# Arquitectura de RSA-Sign

Diagrama de capas y flujos de datos. Referencia para el informe técnico.

## Capas
┌──────────────────────────────────────────────────────────────┐
│ Capa 4 — Interfaces y demostraciones │
│ cli.py · gui.py · demo.py · attacks.py · benchmark.py │
├──────────────────────────────────────────────────────────────┤
│ Capa 3 — RSA con relleno │
│ rsa.py (OAEP · PSS · CRT · blinding · validación) │
│ oaep.py (MGF1-SHA256 · encode · decode) │
│ pss.py (EMSA-PSS-SHA256) │
│ kdf_mac.py (HMAC · PBKDF2 · cifrado de clave privada) │
├──────────────────────────────────────────────────────────────┤
│ Capa 2 — Generación de primos │
│ primes.py (criba · Miller-Rabin 40 rondas · generate_prime) │
├──────────────────────────────────────────────────────────────┤
│ Capa 1 — Base matemática │
│ sha256.py (FIPS 180-4) │
│ mathcore.py (gcd · egcd · modinv · modexp) │
└──────────────────────────────────────────────────────────────┘

text

## Flujo — Firmar un mensaje
msg ──▶ sha256(msg) ──▶ m_hash
│
▼
emsa_pss_encode(m_hash, salt)
│
▼
EM (bytes)
│
▼
int(EM) ──▶ modexp(m, d, n) con CRT + blinding
│
▼
firma s (k bytes)

text

## Flujo — Verificar una firma
firma s ──▶ int(s) ──▶ modexp(s, e, n)
│
▼
EM' (em_len bytes)
│
▼
emsa_pss_verify(m_hash, EM')
│
▼
bool

text

## Flujo — Cifrar con OAEP
msg (≤ k − 66 bytes)
│
▼
oaep_encode(msg, k, label)
│
▼
EM (k bytes)
│
▼
int(EM) ──▶ modexp(m, e, n)
│
▼
criptograma c (k bytes)

text

## Ver también

- `README.md` — instalación y uso.
- `MANUAL_DESPLIEGUE.md` — guía paso a paso.
- `BENCHMARK_RESULTADOS.md` — tiempos medidos.