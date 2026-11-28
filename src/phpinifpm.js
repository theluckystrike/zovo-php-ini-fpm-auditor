'use strict';
// Offline parser and security auditor for php.ini, php-cli.ini, php-fpm.conf, www.conf, .user.ini and opcache.ini.

const DANGEROUS_FUNCS = ['exec', 'shell_exec', 'system', 'passthru', 'proc_open', 'popen'];
const SECURITY_KEYS = new Set([
  'display_errors', 'display_startup_errors', 'expose_php', 'allow_url_include', 'allow_url_fopen',
  'session.cookie_secure', 'session.cookie_httponly', 'session.cookie_samesite', 'session.use_strict_mode',
  'disable_functions', 'open_basedir', 'memory_limit', 'upload_max_filesize', 'post_max_size',
  'opcache.enable', 'opcache.validate_timestamps', 'opcache.revalidate_freq',
  'user', 'group', 'clear_env', 'listen.mode', 'listen', 'pm', 'pm.max_children', 'pm.start_servers',
]);

function isTruthy(val) {
  const s = String(val || '').trim().toLowerCase();
  return s === 'on' || s === '1' || s === 'true' || s === 'yes';
}

function isFalsy(val) {
  const s = String(val || '').trim().toLowerCase();
  return s === 'off' || s === '0' || s === 'false' || s === 'no' || s === '';
}

function parseByteSize(val) {
  const m = String(val || '').trim().match(/^(-?\d+(?:\.\d+)?)\s*([kmg]?)$/i);
  if (!m) return null;
  const num = Number(m[1]);
  if (num < 0) return -1;
  const unit = m[2].toLowerCase();
  if (unit === 'g') return num * 1024 * 1024 * 1024;
  if (unit === 'm') return num * 1024 * 1024;
  if (unit === 'k') return num * 1024;
  return num;
}

function detectFormat(fileName) {
  const lower = String(fileName || 'php.ini').toLowerCase();
  if (lower.includes('fpm') || lower === 'www.conf') return 'PHP-FPM Config';
  if (lower === 'opcache.ini') return 'PHP OPcache INI';
  if (lower === '.user.ini') return 'PHP .user.ini';
  if (lower === 'php-cli.ini') return 'PHP CLI INI';
  return 'PHP INI';
}

function stripInlineComment(raw) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === '\'' && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if ((ch === ';' || ch === '#') && !inSingle && !inDouble) {
      return raw.slice(0, i).trim();
    }
  }
  return raw.trim();
}

function unquote(val) {
  const s = String(val || '').trim();
  if ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith('\'') && s.endsWith('\''))) {
    return s.slice(1, -1);
  }
  return s;
}

function parsePhpIniFpmConfig(input, fileName = 'php.ini') {
  const text = Buffer.isBuffer(input) ? input.toString('utf8') : String(input || '');
  const lines = text.split(/\r?\n/);
  const format = detectFormat(fileName);
  const isFpm = format === 'PHP-FPM Config';

  const sections = [];
  const directives = [];
  const findings = [];
  const mapByKey = new Map();

  let currentSection = isFpm ? 'global' : 'PHP';
  const sectionCounts = new Map();

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const rawLine = lines[i];
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith(';') || trimmed.startsWith('#')) continue;

    const secMatch = trimmed.match(/^\[([^\]]+)\]$/);
    if (secMatch) {
      currentSection = secMatch[1].trim();
      sections.push({
        name: currentSection,
        line: lineNo,
        raw: rawLine,
        isPool: isFpm && currentSection.toLowerCase() !== 'global',
      });
      if (!sectionCounts.has(currentSection)) sectionCounts.set(currentSection, 0);
      continue;
    }

    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    const valRaw = stripInlineComment(trimmed.slice(eqIdx + 1));
    const value = unquote(valRaw);
    if (!key) continue;

    sectionCounts.set(currentSection, (sectionCounts.get(currentSection) || 0) + 1);
    const keyLower = key.toLowerCase();
    const itemFindings = [];

    const addFinding = (severity, rule, message) => {
      const f = { severity, rule, scope: `[${currentSection}] ${key}`, message, line: lineNo };
      itemFindings.push(f);
      findings.push(f);
    };

    if ((keyLower === 'display_errors' || keyLower === 'display_startup_errors') && isTruthy(value)) {
      addFinding('error', 'php-display-errors-on', `${key} is enabled (${value}), exposing stack traces and file paths in production.`);
    }
    if (keyLower === 'expose_php' && isTruthy(value)) {
      addFinding('warning', 'php-expose-php-on', 'expose_php is enabled, broadcasting the exact PHP version in HTTP headers.');
    }
    if (keyLower === 'allow_url_include' && isTruthy(value)) {
      addFinding('error', 'php-allow-url-include-on', 'allow_url_include is enabled, creating a critical remote file inclusion (RFI) risk.');
    }
    if ((keyLower === 'session.cookie_secure' || keyLower === 'session.cookie_httponly' || keyLower === 'session.use_strict_mode') && isFalsy(value)) {
      addFinding('error', 'php-session-cookie-insecure', `${key} is disabled (${value || 'empty'}), weakening session cookie protection.`);
    }
    if (keyLower === 'disable_functions') {
      const disabled = new Set(value.split(',').map((x) => x.trim().toLowerCase()).filter(Boolean));
      const missing = DANGEROUS_FUNCS.filter((fn) => !disabled.has(fn));
      if (!disabled.size || missing.length === DANGEROUS_FUNCS.length) {
        addFinding('warning', 'php-missing-disable-functions', 'disable_functions does not restrict shell execution functions (exec, shell_exec, system, passthru).');
      }
    }
    if (keyLower === 'memory_limit' && String(value).trim() === '-1') {
      addFinding('warning', 'php-memory-unlimited', 'memory_limit is set to -1 (unlimited), risking out-of-memory crashes in web workers.');
    }
    if ((keyLower === 'user' || keyLower === 'group') && value.toLowerCase() === 'root') {
      addFinding('error', 'php-fpm-root-user', `PHP-FPM pool runs as root (${key} = root); use an unprivileged user such as www-data.`);
    }
    if (keyLower === 'clear_env' && isFalsy(value)) {
      addFinding('warning', 'php-fpm-clear-env-no', 'clear_env = no passes all host and container environment variables to PHP workers.');
    }
    if (keyLower === 'listen.mode' && /^0?(666|777)$/.test(value)) {
      addFinding('error', 'php-fpm-listen-world-writable', `listen.mode = ${value} makes the PHP-FPM Unix socket world-writable.`);
    }
    if (keyLower === 'opcache.enable' && isFalsy(value)) {
      addFinding('warning', 'php-opcache-disabled', 'opcache.enable is disabled, degrading production throughput and CPU efficiency.');
    }
    if (keyLower === 'opcache.revalidate_freq' && value === '0') {
      addFinding('warning', 'php-opcache-revalidate-prod', 'opcache.revalidate_freq = 0 checks file timestamps on every request in production.');
    }

    const entry = {
      key,
      keyLower,
      section: currentSection,
      value,
      line: lineNo,
      raw: rawLine,
      isSecurity: SECURITY_KEYS.has(keyLower) || keyLower.startsWith('php_admin_') || keyLower.startsWith('pm.'),
      findings: itemFindings,
    };
    directives.push(entry);
    mapByKey.set(keyLower, entry);
  }

  // Cross-directive check: upload_max_filesize > post_max_size
  const up = mapByKey.get('upload_max_filesize');
  const post = mapByKey.get('post_max_size');
  if (up && post) {
    const upB = parseByteSize(up.value);
    const postB = parseByteSize(post.value);
    if (upB !== null && postB !== null && postB > 0 && upB > postB) {
      const f = {
        severity: 'warning',
        rule: 'php-upload-post-mismatch',
        scope: `[${up.section}] upload_max_filesize`,
        message: `upload_max_filesize (${up.value}) exceeds post_max_size (${post.value}); uploads above post_max_size will fail.`,
        line: up.line,
      };
      up.findings.push(f);
      findings.push(f);
    }
  }

  const rows = [];
  let idx = 0;

  const sectionRows = sections.map((s) => {
    const count = sectionCounts.get(s.name) || 0;
    const row = {
      index: idx++,
      line: s.line,
      name: `[${s.name}]`,
      scope: s.isPool ? 'FPM Pool' : 'INI Section',
      kind: 'section',
      value: `${count} directives`,
      security: s.isPool ? 'Pool' : 'Section',
      badge: s.isPool ? 'pool' : 'section',
      risk: 'ok',
      errorCount: 0,
      warningCount: 0,
      raw: s.raw,
      findings: [],
      attrs: { section: s.name, directives: count, type: s.isPool ? 'FPM Pool' : 'INI Section' },
    };
    rows.push(row);
    return row;
  });

  const directiveRows = directives.map((d) => {
    const errCount = d.findings.filter((f) => f.severity === 'error').length;
    const warnCount = d.findings.filter((f) => f.severity === 'warning').length;
    const risk = errCount > 0 ? 'error' : (warnCount > 0 ? 'warning' : 'ok');
    const security = errCount > 0 ? `${errCount} error(s)` : (warnCount > 0 ? `${warnCount} warning(s)` : 'Clean');
    const row = {
      index: idx++,
      line: d.line,
      name: d.key,
      scope: `[${d.section}]`,
      kind: d.isSecurity ? 'security' : 'directive',
      value: d.value || '(empty)',
      security,
      badge: d.isSecurity ? 'security' : 'directive',
      risk,
      errorCount: errCount,
      warningCount: warnCount,
      raw: d.raw,
      findings: d.findings,
      attrs: { key: d.key, section: d.section, value: d.value || '(empty)', category: d.isSecurity ? 'Security / FPM' : 'Runtime Directive' },
    };
    rows.push(row);
    return row;
  });

  const securityRows = directiveRows.filter((r) => r.kind === 'security' || r.errorCount > 0 || r.warningCount > 0);
  const findingErrors = findings.filter((f) => f.severity === 'error').length;
  const findingWarnings = findings.filter((f) => f.severity === 'warning').length;

  return {
    meta: {
      format,
      fileName,
      poolMode: (mapByKey.get('pm') && mapByKey.get('pm').value) || 'n/a',
      memoryLimit: (mapByKey.get('memory_limit') && mapByKey.get('memory_limit').value) || 'default',
    },
    totalLines: lines.length,
    rows,
    sections: sectionRows,
    directives: directiveRows,
    securityItems: securityRows,
    findings,
    stats: {
      rowCount: rows.length,
      sectionCount: sectionRows.length,
      directiveCount: directiveRows.length,
      securityCount: securityRows.length,
      findingErrors,
      findingWarnings,
    },
  };
}

function csvCell(v) {
  const s = String(v == null ? '' : v);
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function buildAuditMarkdown(entries) {
  const out = ['# PHP INI & FPM Security Audit', ''];
  for (const e of entries) {
    const p = e.parsed;
    out.push(`## ${e.fileName}`);
    out.push('');
    out.push(`Format is ${p.meta.format}. Parsed ${p.stats.sectionCount} sections, ${p.stats.directiveCount} directives, ${p.stats.findingErrors} errors and ${p.stats.findingWarnings} warnings.`);
    out.push('');
    if (!p.findings.length) {
      out.push('No security or hygiene findings detected.');
      out.push('');
    } else {
      out.push('| Severity | Rule | Scope | Line | Message |');
      out.push('| --- | --- | --- | ---: | --- |');
      for (const f of p.findings) {
        out.push(`| ${f.severity.toUpperCase()} | \`${f.rule}\` | ${f.scope} | ${f.line} | ${f.message.replace(/\|/g, '\\|')} |`);
      }
      out.push('');
    }
  }
  return out.join('\n');
}

function buildDiffMarkdown(leftName, left, rightName, right) {
  const lMap = new Map(left.directives.map((d) => [`${d.scope} ${d.name}`, d.value]));
  const rMap = new Map(right.directives.map((d) => [`${d.scope} ${d.name}`, d.value]));
  const keys = Array.from(new Set([...lMap.keys(), ...rMap.keys()])).sort();
  const changes = [];
  for (const k of keys) {
    const lv = lMap.has(k) ? lMap.get(k) : '(missing)';
    const rv = rMap.has(k) ? rMap.get(k) : '(missing)';
    if (lv !== rv) changes.push({ key: k, left: lv, right: rv });
  }
  const out = [
    '# PHP INI & FPM Config Diff',
    '',
    `Compared \`${leftName}\` (${left.stats.directiveCount} directives, ${left.stats.findingErrors} errors) against \`${rightName}\` (${right.stats.directiveCount} directives, ${right.stats.findingErrors} errors).`,
    '',
  ];
  if (!changes.length) {
    out.push('No directive differences detected.');
  } else {
    out.push('| Directive | Baseline | Target |');
    out.push('| --- | --- | --- |');
    for (const c of changes) {
      out.push(`| \`${c.key}\` | \`${String(c.left).replace(/\|/g, '\\|')}\` | \`${String(c.right).replace(/\|/g, '\\|')}\` |`);
    }
  }
  out.push('');
  return out.join('\n');
}

function buildInventoryMarkdown(parsed, fileName) {
  const out = [
    `# PHP INI & FPM Config Inventory (${fileName})`,
    '',
    `Parsed ${parsed.stats.sectionCount} sections, ${parsed.stats.directiveCount} directives, ${parsed.stats.findingErrors} errors and ${parsed.stats.findingWarnings} warnings.`,
    '',
    '| Name | Scope | Kind | Value | Security | Line |',
    '| --- | --- | --- | --- | --- | ---: |',
  ];
  for (const r of parsed.rows) {
    out.push(`| \`${r.name}\` | ${r.scope} | ${r.kind} | \`${String(r.value).replace(/\|/g, '\\|')}\` | ${r.security} | ${r.line} |`);
  }
  out.push('');
  return out.join('\n');
}

function buildInventoryCsv(parsed) {
  const lines = ['name,scope,kind,value,security,risk,line'];
  for (const r of parsed.rows) {
    lines.push([r.name, r.scope, r.kind, r.value, r.security, r.risk, r.line].map(csvCell).join(','));
  }
  return `${lines.join('\n')}\n`;
}

module.exports = {
  parsePhpIniFpmConfig,
  buildAuditMarkdown,
  buildDiffMarkdown,
  buildInventoryMarkdown,
  buildInventoryCsv,
};
