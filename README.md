# PHP INI & FPM Auditor for VS Code

Inspect `php.ini`, `php-cli.ini`, `php-fpm.conf`, `www.conf`, `.user.ini` and `opcache.ini` files in VS Code with zero network calls. Production PHP and FPM configs often hide risky defaults such as `display_errors = On`, `expose_php = On`, `allow_url_include = On`, insecure session cookie flags, unlimited `memory_limit = -1`, `user = root` FPM pools, `clear_env = no` secret leaks and world-writable socket permissions (`listen.mode = 0666`). This extension parses PHP INI and FPM files statically in plain JavaScript without running PHP, Docker or cloud services.

![PHP INI & FPM Auditor showing parsed sections, directives, FPM pool settings and hardening findings](https://github.com/theluckystrike/zovo-php-ini-fpm-auditor/raw/HEAD/images/screenshot.png)

## What it opens

- PHP runtime configuration files (`php.ini`, `php-cli.ini`, `.user.ini`).
- PHP-FPM daemon and pool configuration files (`php-fpm.conf`, `www.conf`).
- OPcache configuration files (`opcache.ini`).

## The free part

- Summary bar shows config format, section count, directive count, FPM pool settings and security findings.
- Config table lists every parsed section, directive and pool rule with scope, value and risk status.
- Sections view lists INI sections and FPM worker pools with directive counts.
- Security & FPM view highlights session cookies, `disable_functions`, `open_basedir`, `memory_limit`, OPcache and FPM worker settings.
- Findings view flags `display_errors = On`, `expose_php = On`, `allow_url_include = On`, insecure session cookies, empty `disable_functions`, unlimited memory, root FPM pools, `clear_env = no`, world-writable sockets and upload limit mismatches.

## The Pro tools, with 1 free try

Pro adds the audit, diff and export steps. Generate a Markdown security, session, OPcache and FPM pool audit for one config or a folder, compare two PHP INI or FPM configs in Markdown, or export Markdown and CSV directive inventories locally. Your first try of each Pro tool is free. Zovo Pro is USD 19 once, and the team licence is USD 59.

## Why not plain text

Production `php.ini` files exceed 1,500 lines of comments and directives while FPM pools spread `pm.max_children`, `clear_env` and socket permissions across separate files. A local auditor puts runtime hardening, session posture and FPM worker safety on one screen without executing PHP.

## More tools by Zovo

See full docs and install options at [vscode.zovo.one/extensions/zovo-php-ini-fpm-auditor/](https://vscode.zovo.one/extensions/zovo-php-ini-fpm-auditor/), browse Open VSX builds at [vscode.zovo.one/open-vsx/](https://vscode.zovo.one/open-vsx/), check team licensing at [vscode.zovo.one/enterprise/](https://vscode.zovo.one/enterprise/), or view [Zovo Pro](https://vscode.zovo.one/pro/).

Related offline Zovo tools include [Laravel & Composer Viewer](https://open-vsx.org/extension/zovo/zovo-laravel-composer-viewer), [PHPUnit & PHPStan Viewer](https://open-vsx.org/extension/zovo/zovo-phpunit-phpstan-viewer) and [Nginx Config Inspector](https://open-vsx.org/extension/zovo/zovo-nginx-config).
