# AGENTS.md — versaORM

Contexto por-repo para agentes (Hermes/OpenCode/Claude). Creado 2026-12-06 desde inspección real (composer.json, configs phpunit, estructura). Si algo acá no calza con el código, manda el código.

## Stack real

- **Librería ORM para PHP ^8.4** (`composer.json`: require mínimo php + ext-json). La consumen las apps Versa* como `versaorm/versaorm-php` → cambios de API acá impactan a todo el ecosistema: compatibilidad primero, anotar en `CHANGELOG.md`.
- Docs en `docs/`, ejemplos en `example/`, CI en `.github/`. Skills locales del repo en `.agents/skills/`.
- Calidad configurada en raíz: `phpstan.neon` (+ baseline), `mago.toml`, `.php-cs-fixer.dist.php`, `phpactor`.

## Comandos (scripts composer reales)

- Tests por motor: `composer test-sqlite` (rápido, sin infra) · `test-mysql` / `test-mysql-fast` · `test-postgresql` / `test-postgresql-fast` · `test-all` · `test-coverage`.
- Análisis/formato: `composer phpstan` · `composer mago:lint` · `composer mago:fmt` · `composer cs:fix` · atajo `composer fix`.
- Configs phpunit separadas por motor (`phpunit-sqlite.xml`, `phpunit-mysql.xml`, etc.): respetar esa separación al agregar tests.

## Reglas de trabajo

- Nada de SQL manual fuera del ORM sin justificar; el valor del proyecto es minimizar SQL en las apps.
- Cambios de API pública: mantener retrocompatibilidad o documentar ruptura en `CHANGELOG.md`.
- Gramática global: skill `pro-coding` (verificar toplevel, árbol limpio o parar, tests reales).

## Verificación

```bash
composer test-sqlite   # mínimo siempre
~/.hermes/skills/software-development/pro-coding/scripts/repo_check.sh . --run
```
