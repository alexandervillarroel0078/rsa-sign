# Política de Seguridad

## Versiones soportadas

Este es un proyecto académico para la materia ELC107 de la UAGRM.
**No está pensado para proteger datos reales en producción.**

| Versión | Soportada |
|---------|-----------|
| 1.2.x   | ✅         |
| 1.1.x   | ⚠️ Solo fixes críticos |
| 1.0.x   | ❌         |

## Limitaciones conocidas

- La exponenciación modular no es de tiempo constante (blinding mitiga, no elimina).
- PBKDF2 usa 4000 iteraciones (OWASP recomienda 600 000 para producción).
- RSA no es híbrido: OAEP cifra como máximo `k − 66` bytes.
- Las claves privadas en formato antiguo (`{n, d}`) no admiten CRT.

## Reportar una vulnerabilidad

Si encuentras un problema de seguridad, **no abras un issue público**.
Escribe a los autores con:

1. Descripción del problema y el módulo afectado (`src/*.py`).
2. Pasos para reproducirlo.
3. Impacto esperado.

**No se ofrece recompensa económica** — es un proyecto de curso.

## Buenas prácticas de uso

- Genera claves de **mínimo 2048 bits** para pruebas serias.
- No uses `--insecure-plain` fuera de entornos de prueba.
- No reutilices el mismo par de claves entre proyectos.
- Verifica la huella SHA-256 de la clave pública por un canal alternativo.

## Referencias

- [RFC 8017 — PKCS#1 v2.2](https://datatracker.ietf.org/doc/html/rfc8017)
- [FIPS 180-4 — SHA-256](https://csrc.nist.gov/publications/detail/fips/180/4/final)
- [FIPS 186-4 — DSA/RSA](https://csrc.nist.gov/publications/detail/fips/186/4/final)