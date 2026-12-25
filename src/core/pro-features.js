'use strict';

const { createHash } = require('node:crypto');
const { RULES, analyze } = require('./auditor');

function planFixes(yamlText, auditResult) {
  if (auditResult?.syntaxErrors > 0 || typeof yamlText !== 'string') return '';
  const { fixes, result } = analyze(yamlText, { ignoreRules: auditResult?.ignoreRules });
  if (result.syntaxErrors || !fixes.length || /\r(?!\n)/.test(yamlText)) return '';
  const lines = yamlText.split('\n');
  const crlf = yamlText.includes('\r\n');
  if (crlf && /(?<!\r)\n/.test(yamlText)) return '';
  const byLine = new Map();
  for (const { target, fields, wrap } of fixes) {
    if (target.form !== 'block' || target.type !== 'map' || target.end >= lines.length) continue;
    const indent = ' '.repeat(target.indent);
    const inserted = wrap ? [indent + 'securityContext:', ...fields.map((field) => indent + '  ' + field)] :
      fields.map((field) => indent + field);
    if (!byLine.has(target.end)) byLine.set(target.end, []);
    byLine.get(target.end).push({ indent: target.indent, lines: inserted });
  }

  const hunks = [];
  let offset = 0;
  const updated = [...lines];
  for (const [line, groups] of [...byLine].sort((a, b) => a[0] - b[0])) {
    const additions = groups.sort((a, b) => b.indent - a.indent).flatMap((group) => group.lines);
    const first = line + offset;
    hunks.push('@@ -' + line + ',0 +' + (first + 1) + ',' + additions.length + ' @@');
    hunks.push(...additions.map((addition) => '+' + addition + (crlf ? '\r' : '')));
    updated.splice(first, 0, ...additions);
    offset += additions.length;
  }
  if (!offset) return '';
  const after = analyze(updated.join('\n'), { ignoreRules: auditResult?.ignoreRules }).result;
  if (after.syntaxErrors || after.resourceCount !== result.resourceCount) return '';
  return ['--- a/manifest.yaml', '+++ b/manifest.yaml', ...hunks, ''].join('\n');
}

const validLine = (line) => Number.isSafeInteger(line) && line >= 1 ? line : 1;
const probeMessages = new Set([
  'Long-running container is missing its livenessProbe.',
  'Long-running container is missing its readinessProbe.',
]);

function rows(result) {
  if (!Array.isArray(result?.findings)) return [];
  // Report text comes from the rule catalog and the fixed probe messages.
  return result.findings.flatMap((entry) => {
    const { ruleId, line, document, message } = entry ?? {};
    if (!Object.hasOwn(RULES, ruleId)) return [];
    const rule = RULES[ruleId];
    const detail = ruleId === 'KG-011' && probeMessages.has(message) ? message : undefined;
    return [{ ...rule, title: detail ?? rule.title, detail, line: validLine(line), document: validLine(document) }];
  });
}

const sarifLevel = { Error: 'error', Critical: 'error', High: 'warning', Medium: 'warning', Low: 'note' };

function exportSarif(result) {
  const rules = Object.values(RULES);
  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: { driver: {
        name: 'ManifestLantern',
        version: '1.0.0',
        rules: rules.map(({ id, title, help, severity }) => ({
          id, name: title,
          shortDescription: { text: title },
          fullDescription: { text: help },
          help: { text: help },
          defaultConfiguration: { level: sarifLevel[severity] },
          properties: { severity },
        })),
      } },
      results: rows(result).map(({ id, title, severity, line, document, detail }) => {
        const fingerprintFields = [id, document, line];
        if (detail) fingerprintFields.push(detail);
        return {
          ruleId: id,
          ruleIndex: rules.findIndex((rule) => rule.id === id),
          level: sarifLevel[severity],
          message: { text: title },
          locations: [{ physicalLocation: { artifactLocation: { uri: 'manifest.yaml' }, region: { startLine: line } } }],
          partialFingerprints: {
            'ruleLocation/v1': createHash('sha256').update(JSON.stringify(fingerprintFields)).digest('hex'),
          },
        };
      }),
    }],
  };
  return JSON.stringify(sarif, null, 2) + '\n';
}

function csvCell(value) {
  let text = String(value ?? '');
  if (/^[\t\r\n]|^[\s\uFEFF]*[=+@-]/u.test(text)) text = "'" + text;
  return '"' + text.replaceAll('"', '""') + '"';
}

function exportCsv(result) {
  const header = ['Rule', 'Severity', 'Document', 'Line', 'Finding', 'Remediation'];
  const values = rows(result).map(({ id, severity, document, line, title, help }) => [id, severity, document, line, title, help]);
  return [header, ...values].map((row) => row.map(csvCell).join(',')).join('\r\n') + '\r\n';
}

function markdownCell(value) {
  return String(value ?? '')
    .replace(/[\r\n\u2028\u2029]/g, ' ')
    .replace(/[&<>"'\\|#()[\]!*_~\x60]/g, (char) => '&#' + char.charCodeAt(0) + ';');
}

function exportMarkdown(result) {
  const lines = ['# ManifestLantern audit', '', '| Rule | Severity | Document | Line | Finding | Remediation |', '| --- | --- | --- | --- | --- | --- |'];
  for (const { id, severity, document, line, title, help } of rows(result)) {
    lines.push('| ' + [id, severity, document, line, title, help].map(markdownCell).join(' | ') + ' |');
  }
  return lines.join('\n') + '\n';
}

module.exports = { planFixes, exportSarif, exportCsv, exportMarkdown, csvCell, markdownCell };
