import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { audit } from '../src/core/auditor.js';
import { csvCell, markdownCell, exportCsv, exportMarkdown, exportSarif, planFixes } from '../src/core/pro-features.js';
import { credential, has, pod, rbac, secured, token } from './fixtures.mjs';

test('unified diff applies through patch and preserves secrets in the input manifest', () => {
  const text = credential + '---\n' + pod;
  const patch = planFixes(text, audit(text));
  assert.doesNotMatch(patch, new RegExp(token));
  assert.match(patch, /@@ -\d+,0 \+\d+,\d+ @@/);
  const dir = mkdtempSync(fileURLToPath(new URL('./patch-check-', import.meta.url)));
  try {
    const file = dir + '/manifest.yaml';
    writeFileSync(file, text);
    execFileSync('patch', ['-s', '--batch', file], { cwd: dir, input: patch });
    const updated = readFileSync(file, 'utf8');
    assert.match(updated, new RegExp(token));
    const result = audit(updated);
    assert.equal(result.syntaxErrors, 0);
    assert.equal(result.resourceCount, 2);
    for (const id of ['KG-002', 'KG-003', 'KG-007', 'KG-014']) assert.equal(has(result, id), false);
    assert.equal(has(result, 'KG-013'), true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('fix planner withholds output on any syntax error, even with a stale audit result', () => {
  assert.equal(planFixes(pod + '---\nroot: [unclosed\n', audit(pod)), '');
  assert.equal(planFixes(pod, { syntaxErrors: 1 }), '');
});

test('fix planner does not rewrite explicit conflicting security settings', () => {
  const text = secured.replace('automountServiceAccountToken: false', 'automountServiceAccountToken: true')
    .replace('privileged: false', 'privileged: true\n      runAsUser: 0')
    .replace('allowPrivilegeEscalation: false', 'allowPrivilegeEscalation: true')
    .replace('readOnlyRootFilesystem: true', 'readOnlyRootFilesystem: false');
  assert.equal(planFixes(text, audit(text)), '');
});

test('fix planner never rewrites an existing flow security context', () => {
  const text = pod + '    securityContext: {privileged: true}\n';
  const diff = planFixes(text);
  assert.match(diff, /\+ {2}automountServiceAccountToken: false/);
  assert.doesNotMatch(diff, /privileged|readOnlyRootFilesystem|allowPrivilegeEscalation|runAsNonRoot/);
});

test('fix planner respects file and option ignores', () => {
  const text = '# kubeguard-disable-file KG-002\n' + pod;
  const diff = planFixes(text, audit(text, { ignoreRules: ['KG-003', 'KG-007'] }));
  assert.match(diff, /automountServiceAccountToken/);
  assert.doesNotMatch(diff, /runAsNonRoot|allowPrivilegeEscalation|readOnlyRootFilesystem/);
});

test('diff is withheld where EOF is unterminated and insertion is unsafe', () => {
  assert.equal(planFixes(pod.trimEnd()), '');
});

test('CRLF diff preserves CRLF addition lines', () => {
  const diff = planFixes(pod.replaceAll('\n', '\r\n'));
  assert.match(diff, /false\r\n/);
  assert.doesNotMatch(diff, /\+[^\n]*false(?<!\r)\n/);
});

for (const [name, render] of [['SARIF', exportSarif], ['CSV', exportCsv], ['Markdown', exportMarkdown]]) {
  test(name + ' excludes raw credentials and document-derived fields', () => {
    const input = credential.replace('kind: Pod', 'kind: Pod\nmetadata: {name: ' + token + ', namespace: ' + token + '}');
    const result = audit(input);
    const report = render(result);
    assert.equal(report.includes(token), false);
    assert.match(report, /KG-013/);
    result.findings[0].message = token;
    assert.equal(render(result).includes(token), false);
  });
}

test('SARIF has catalog metadata, one-based positions and deterministic fingerprints', () => {
  const result = audit(rbac);
  const text = exportSarif(result);
  assert.equal(exportSarif(result), text);
  const sarif = JSON.parse(text);
  assert.equal(sarif.version, '2.1.0');
  const run = sarif.runs[0];
  assert.equal(run.tool.driver.rules.length, 16);
  const entry = run.results[0];
  assert.equal(entry.ruleId, 'KG-012');
  assert.equal(entry.ruleIndex, 12);
  assert.equal(entry.level, 'error');
  assert.equal(entry.locations[0].physicalLocation.region.startLine, 6);
  assert.match(entry.partialFingerprints['ruleLocation/v1'], /^[a-f\d]{64}$/);
});

for (const prefix of ['=', '+', '-', '@', '\t', '\r', '\n', '  =', '\uFEFF=']) {
  test('CSV neutralizes formula prefix ' + JSON.stringify(prefix), () => {
    assert.ok(csvCell(prefix + '1+2').startsWith("\"'"));
  });
}

test('CSV uses CRLF records and doubles embedded quotes', () => {
  assert.equal(csvCell('x,"y"'), '"x,""y"""');
  assert.equal(exportCsv(audit(rbac)).split('\r\n').length, 3);
  assert.doesNotMatch(exportCsv(audit(rbac)), /(?<!\r)\n/);
});

test('Markdown cells escape HTML, links, headings, pipes and line breaks', () => {
  const dangerous = '<a href="example">&</a> | [text](link) #heading\r\n\u2028\u2029';
  const escaped = markdownCell(dangerous);
  assert.doesNotMatch(escaped, /[<>|()[\]\r\n\u2028\u2029]/);
  assert.match(escaped, /&#60;a/);
  assert.match(escaped, /&#91;text&#93;&#40;link&#41;/);
  assert.match(escaped, /&#35;heading {4}$/);
});
