# Changelog

## 0.1.0 - 2026-11-28

- Initial release of PHP INI & FPM Auditor for VS Code and Open VSX.
- Offline parser and security auditor for `php.ini`, `php-cli.ini`, `php-fpm.conf`, `www.conf`, `.user.ini` and `opcache.ini`.
- Detects `display_errors = On`, `expose_php = On`, `allow_url_include = On`, insecure session cookies, missing `disable_functions`, unlimited `memory_limit`, root FPM pools, `clear_env = no`, world-writable `listen.mode`, OPcache issues and upload limit mismatches.
- Includes Zovo Pro tools (1 free try each) for Markdown security audit, two-config Markdown diff and Markdown/CSV inventory export.
