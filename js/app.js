import { RULES, audit, planFixes, exportSarif, exportCsv, exportMarkdown } from './kubeguard-engine.js';
import { presets } from './presets.js';

const byId = (id) => document.getElementById(id);
const source = byId('source');
const preset = byId('preset');
const severity = byId('severity');
const rule = byId('rule');
const search = byId('search');
const findings = byId('findings');
const inputLimit = 2 * 1024 * 1024;

let result = null;
let auditTimer;
let readVersion = 0;
let egressViolation = false;

const reports = [
  ['sarif', 'sarif', 'application/sarif+json', exportSarif],
  ['csv', 'csv', 'text/csv', exportCsv],
  ['markdown', 'md', 'text/markdown', exportMarkdown],
];

function element(tag, text) {
  const node = document.createElement(tag);
  node.textContent = text;
  return node;
}

function addOption(select, value, text) {
  const option = element('option', text);
  option.value = value;
  select.append(option);
}

for (const item of presets) addOption(preset, item.id, item.label);
for (const value of new Set(Object.values(RULES).map((item) => item.severity))) {
  addOption(severity, value, value);
}
for (const item of Object.values(RULES)) addOption(rule, item.id, item.id + ' · ' + item.title);

function drawFindings() {
  const term = search.value.trim().toLowerCase();
  const rows = document.createDocumentFragment();
  let shown = 0;
  const displayLimit = 500;
  for (const entry of result?.findings ?? []) {
    const { id, title, help, severity: level } = RULES[entry.ruleId];
    if (severity.value && severity.value !== level || rule.value && rule.value !== id) continue;
    if (!([id, title, level, help].join(' ').toLowerCase().includes(term))) continue;
    shown++;
    if (shown > displayLimit) continue;
    const row = document.createElement('tr');
    row.dataset.rule = id;
    row.dataset.severity = level;
    const detail = document.createElement('td');
    detail.append(element('strong', title), element('span', help));
    row.append(element('td', id), element('td', level), element('td', (entry.document ?? 1) + ' / ' + entry.line), detail);
    rows.append(row);
  }
  findings.replaceChildren(rows);
  byId('filter-status').textContent = shown > displayLimit
    ? 'Showing the first ' + displayLimit + ' of ' + shown + ' matches. Refine the filters or download the full report.'
    : result?.findings.length && !shown ? 'No findings match these filters.' : '';
}

function setReportAvailability(available) {
  for (const [id] of reports) byId(id).disabled = !available;
  byId('export-status').textContent = '';
}

function runAudit() {
  clearTimeout(auditTimer);
  const yaml = source.value;
  result = yaml.trim() ? audit(yaml) : null;
  // Blank or comment-only input has no resource coverage.
  if (result && !result.resourceCount && !result.syntaxErrors) result = null;
  byId('score').textContent = result?.score ?? '—';
  byId('grade').textContent = byId('grade').dataset.grade = result?.grade ?? '—';
  byId('count').textContent = result?.findings.length ?? '—';
  const status = !result
    ? 'Add at least one Kubernetes resource to see a score.'
    : result.syntaxErrors
      ? result.syntaxErrors + ' input or syntax issue(s). Check the KG-000 rows before using the score.'
      : result.resourceCount + ' resource(s) reviewed' + (result.findings.length ? '.' : ' with zero findings.');
  byId('audit-status').textContent = result?.ignoreRules.length
    ? status + ' File-level suppressions: ' + result.ignoreRules.join(', ') + '.'
    : status;

  drawFindings();
  const diff = result ? planFixes(yaml, result) : '';
  byId('diff').textContent = diff || (result?.syntaxErrors
    ? 'Fix input or syntax issues to see hardening suggestions.'
    : 'No hardening additions to preview.');
  setReportAvailability(Boolean(result));
}

function clearPreset() {
  preset.value = '';
  byId('preset-description').textContent = '';
}

function usePreset() {
  readVersion++;
  byId('file-status').textContent = '';
  const active = presets.find((item) => item.id === preset.value);
  if (active) source.value = active.yaml;
  byId('preset-description').textContent = active?.summary ?? '';
  severity.value = rule.value = search.value = '';
  runAudit();
}

function readFile(file) {
  if (!file) return;
  const version = ++readVersion;
  const status = byId('file-status');
  if (file.size > inputLimit) {
    status.textContent = 'Choose a YAML file of 2 MiB or less.';
    return;
  }
  const reader = new FileReader();
  status.textContent = 'Reading local file…';
  reader.addEventListener('load', () => {
    if (version !== readVersion) return;
    source.value = reader.result;
    clearPreset();
    status.textContent = 'Opened locally: ' + file.name;
    runAudit();
  });
  reader.addEventListener('error', () => {
    if (version === readVersion) status.textContent = 'Could not read the file. Try opening it again.';
  });
  reader.readAsText(file);
}

preset.addEventListener('change', usePreset);
source.addEventListener('input', () => {
  readVersion++;
  clearPreset();
  byId('file-status').textContent = '';
  byId('audit-status').textContent = 'Auditing…';
  setReportAvailability(false);
  clearTimeout(auditTimer);
  auditTimer = setTimeout(runAudit, 150);
});
byId('manifest-file').addEventListener('change', (event) => {
  readFile(event.target.files[0]);
  event.target.value = '';
});
for (const type of ['dragover', 'dragleave', 'drop']) {
  source.addEventListener(type, (event) => {
    if (!event.dataTransfer.types.includes('Files')) return;
    event.preventDefault();
    source.classList.toggle('dragging', type === 'dragover');
    if (type === 'drop') readFile(event.dataTransfer.files[0]);
  });
}
for (const select of [severity, rule]) select.addEventListener('change', drawFindings);
search.addEventListener('input', drawFindings);

for (const [id, extension, type, format] of reports) {
  byId(id).addEventListener('click', () => {
    const filename = 'kubeguard-audit.' + extension;
    const url = URL.createObjectURL(new Blob([format(result)], { type }));
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    byId('export-status').textContent = 'Download started for ' + filename + '.';
  });
}

const probePath = new URL('./egress-probe', location.href).href;
const egressButton = byId('verify-egress');
document.addEventListener('securitypolicyviolation', (event) => {
  if (event.effectiveDirective !== 'connect-src' || event.blockedURI !== probePath) return;
  egressViolation = true;
  byId('egress-status').textContent = 'Blocked by the browser (connect-src).';
});

egressButton.addEventListener('click', async () => {
  const status = byId('egress-status');
  egressViolation = false;
  status.textContent = 'Testing with an empty request…';
  egressButton.disabled = true;
  try {
    await fetch('./egress-probe', { cache: 'no-store', credentials: 'omit' });
    status.textContent = 'The request was allowed. Network isolation failed.';
  } catch {
    if (!egressViolation) status.textContent = 'The request failed. Waiting for CSP confirmation…';
  } finally {
    egressButton.disabled = false;
  }
});

preset.value = presets[0].id;
usePreset();
