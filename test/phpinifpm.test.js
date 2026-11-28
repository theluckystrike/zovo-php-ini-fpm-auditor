'use strict';
const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const {
  parsePhpIniFpmConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
} = require('../src/phpinifpm');
const { PhpIniFpmViewModel } = require('../src/view');
const { editorHtml, csp } = require('../src/html');

const sampleIni = fs.readFileSync(path.join(__dirname, '..', 'samples', 'php.ini'), 'utf8');
const sampleFpm = fs.readFileSync(path.join(__dirname, '..', 'samples', 'www.conf'), 'utf8');

describe('PHP INI & FPM Auditor parser and security checks', () => {
  it('parses sample php.ini with sections, directives and findings', () => {
    const parsed = parsePhpIniFpmConfig(sampleIni, 'php.ini');
    assert.equal(parsed.meta.format, 'PHP INI');
    assert.equal(parsed.stats.sectionCount, 3);
    assert.ok(parsed.stats.directiveCount >= 12);
    assert.ok(parsed.stats.findingErrors >= 4);
    assert.ok(parsed.stats.findingWarnings >= 4);
  });

  it('flags display_errors, expose_php, allow_url_include, insecure session cookies, memory_limit, disable_functions, opcache and upload mismatch', () => {
    const parsed = parsePhpIniFpmConfig(sampleIni, 'php.ini');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('php-display-errors-on'));
    assert.ok(rules.has('php-expose-php-on'));
    assert.ok(rules.has('php-allow-url-include-on'));
    assert.ok(rules.has('php-session-cookie-insecure'));
    assert.ok(rules.has('php-memory-unlimited'));
    assert.ok(rules.has('php-missing-disable-functions'));
    assert.ok(rules.has('php-opcache-revalidate-prod'));
    assert.ok(rules.has('php-upload-post-mismatch'));
  });

  it('parses sample www.conf FPM pool and flags root user, world-writable socket and clear_env=no', () => {
    const parsed = parsePhpIniFpmConfig(sampleFpm, 'www.conf');
    assert.equal(parsed.meta.format, 'PHP-FPM Config');
    const rules = new Set(parsed.findings.map((f) => f.rule));
    assert.ok(rules.has('php-fpm-root-user'));
    assert.ok(rules.has('php-fpm-listen-world-writable'));
    assert.ok(rules.has('php-fpm-clear-env-no'));
  });

  it('reports zero findings on hardened production php.ini', () => {
    const clean = [
      '[PHP]',
      'display_errors = Off',
      'expose_php = Off',
      'allow_url_include = Off',
      'memory_limit = 256M',
      'upload_max_filesize = 16M',
      'post_max_size = 32M',
      'disable_functions = exec,shell_exec,system,passthru,proc_open,popen',
      '[Session]',
      'session.cookie_secure = 1',
      'session.cookie_httponly = 1',
      'session.use_strict_mode = 1',
      '[opcache]',
      'opcache.enable = 1',
      'opcache.revalidate_freq = 60',
    ].join('\n');
    const parsed = parsePhpIniFpmConfig(clean, 'php.ini');
    assert.equal(parsed.stats.findingErrors, 0);
    assert.equal(parsed.stats.findingWarnings, 0);
  });

  it('supports view model filtering, pagination and detail lookup', () => {
    const parsed = parsePhpIniFpmConfig(sampleIni, 'php.ini');
    const vm = new PhpIniFpmViewModel(parsed, 'php.ini', sampleIni.length);
    assert.equal(vm.totalCount(), parsed.rows.length);
    const fCount = vm.setFilter({ kind: 'findings' });
    assert.ok(fCount > 0 && fCount < vm.totalCount());
    const tCount = vm.setFilter({ text: 'session' });
    assert.ok(tCount >= 2);
    const d = vm.detail(0);
    assert.ok(d && d.name);
  });

  it('generates audit, diff, inventory markdown and csv reports', () => {
    const p1 = parsePhpIniFpmConfig(sampleIni, 'php.ini');
    const p2 = parsePhpIniFpmConfig(sampleFpm, 'www.conf');
    const audit = buildAuditMarkdown([{ fileName: 'php.ini', parsed: p1 }]);
    assert.match(audit, /PHP INI & FPM Security Audit/);
    assert.match(audit, /php-display-errors-on/);
    const diff = buildDiffMarkdown('php.ini', p1, 'www.conf', p2);
    assert.match(diff, /PHP INI & FPM Config Diff/);
    const invMd = buildInventoryMarkdown(p1, 'php.ini');
    assert.match(invMd, /PHP INI & FPM Config Inventory/);
    const invCsv = buildInventoryCsv(p1);
    assert.match(invCsv, /^name,scope,kind,value,security,risk,line/m);
  });

  it('builds strict CSP editor HTML', () => {
    const html = editorHtml({ cspSource: 'vscode-webview://x', script: 'a.js', styleUri: 'a.css', title: 'php.ini', nonce: 'abc123' });
    assert.match(html, /default-src 'none'/);
    assert.match(html, /script-src 'nonce-abc123'/);
    assert.match(csp('vscode-webview://x', 'n1'), /style-src vscode-webview:\/\/x 'nonce-n1'/);
  });
});
