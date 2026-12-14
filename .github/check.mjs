import { test } from 'node:test';
import { createRequire } from 'node:module';
// Privacy checks for Glyphbeat. Diagnostics deliberately omit matched values.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { lstatSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ALLOWED_FILES = Object.freeze([
  '.github/check.mjs', '.github/workflows/check.yml', '.gitignore',
  'README.md', 'LICENSE', 'index.html',
]);

const NOREPLY = /^(?:\d+\+)?[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?(?:\[bot\])?@users\.noreply\.github\.com$/i;
const GITHUB_SERVICE = Object.freeze({ name: 'GitHub', email: 'noreply@github.com' });
const EMAIL = /[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi;
const CONTENT_RULES = [
  ['private-key', /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/],
  ['github-token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b/],
  ['cloud-access-key', /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/],
  ['service-secret', /\b(?:sk-[A-Za-z0-9_-]{24,}|[sr]k_live_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{16,})\b/],
  ['jwt', /\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b/],
  ['personal-path', /(?:[A-Za-z]:[\\/]Users[\\/][^\s\\/"'<>]+|\/(?:Users|home)\/[^/\s"'<>]+\/)/],
  ['private-drive-link', /https:\/\/(?:drive|docs)\.google\.com\/(?:file\/d\/|document\/d\/|spreadsheets\/d\/|presentation\/d\/|drive\/folders\/)/i],
  ['embedded-url-password', /https?:\/\/[^\s:@/]+:[^\s:@/]+@/i],
  ['embedded-secret', /\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|password)\b["']?\s*[:=]\s*["'][A-Za-z0-9+/_=.-]{24,}['"]/i],
];
const RUNTIME_RULES = [
  ['runtime-network-api', /\b(?:fetch|XMLHttpRequest|WebSocket|EventSource|sendBeacon)\s*\(/],
  ['external-runtime-resource', /<(?:script|link|img|iframe|audio|video|source)\b[^>]*\b(?:src|href|srcset)\s*=\s*["']\s*(?:https?:)?\/\//i],
  ['external-css-resource', /(?:@import\s*|url\(\s*)["']?(?:https?:)?\/\//i],
  ['remote-form', /<form\b[^>]*\baction\s*=\s*["']\s*(?:https?:)?\/\//i],
];

function finding(path, code, text, offset = 0) {
  return { path, code, line: text.slice(0, offset).split('\n').length };
}

export function inspectText(path, text) {
  const findings = [];
  for (const [code, pattern] of [...CONTENT_RULES, ...(path.endsWith('index.html') ? RUNTIME_RULES : [])]) {
    const match = pattern.exec(text);
    if (match) findings.push(finding(path, code, text, match.index));
  }
  for (const match of text.matchAll(EMAIL)) {
    const candidate = match[0].replace(/^['`]+/, '');
    if (!NOREPLY.test(candidate) && candidate !== GITHUB_SERVICE.email) findings.push(finding(path, 'personal-email', text, match.index));
  }
  if (text.includes('\0')) findings.push({ path, code: 'unexpected-binary-content' });
  return findings;
}

export function inspectCommit(metadata, { project = 'Glyphbeat', allowedAliases = [] } = {}) {
  const commit = metadata.commit ?? metadata;
  const findings = [];
  for (const role of ['author', 'committer']) {
    const person = commit[role] ?? {};
    const email = typeof person.email === 'string' ? person.email : '';
    const service = email === GITHUB_SERVICE.email && person.name === GITHUB_SERVICE.name;
    if (!NOREPLY.test(email) && !service) findings.push({ code: 'commit-email', role });
    const alias = email.split('@')[0].replace(/^\d+\+/, '');
    const allowedNames = new Set([project, `${project} contributors`, `${project} maintainers`, ...allowedAliases]);
    if (NOREPLY.test(email)) allowedNames.add(alias);
    if (service) allowedNames.add(GITHUB_SERVICE.name);
    if (!allowedNames.has(person.name)) findings.push({ code: 'commit-name', role });
  }
  return findings;
}

export function inspectDefaultExport(artifact, { sourceText = '' } = {}) {
  const findings = [];
  const privateField = /(?:source|original|input|prompt|token|motif|raw|character|hash)/i;
  const seen = new Set();
  const walk = (obj, path = '') => {
    if (!obj || typeof obj !== 'object') return;
    for (const [key, value] of Object.entries(obj)) {
      const currentPath = path ? `${path}.${key}` : key;
      if (privateField.test(key)) {
        findings.push({ code: 'private-field-leak', path: currentPath });
      }
      if (typeof value === 'string' && sourceText && value.includes(sourceText)) {
        findings.push({ code: 'source-leak', path: currentPath });
      }
      walk(value, currentPath);
    }
  };
  walk(artifact);
  return findings;
}

test('index.html exists and is valid', () => {
  const html = readFileSync('index.html', 'utf8');
  assert.ok(html.length > 0, 'index.html should not be empty');
  assert.match(html, /<html/i, 'index.html should contain an html tag');
});
