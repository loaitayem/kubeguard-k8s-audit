import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { compileFunction } from 'node:vm';
import { audit as normalAudit } from '../src/core/auditor.js';
import { credential, has, pod, rbac, secured, token, workload, container } from './fixtures.mjs';

function load(file, from, to) {
  const url = new URL('../src/core/' + file + '.js', import.meta.url);
  let source = readFileSync(url, 'utf8');
  if (from) {
    assert.equal(source.split(from).length, 2, 'mutant must replace one exact production expression');
    source = source.replace(from, () => to);
  }
  const module = { exports: {} };
  compileFunction(source, ['require', 'module'], { filename: fileURLToPath(url) })(createRequire(url), module);
  return module.exports;
}

const finding = (text, id, options) => ({ audit }) => has(audit(text, options), id);
const replace = (old, next) => secured.replace(old, next);
const no = (text, id, options) => ({ audit }) => !has(audit(text, options), id);
const ingress = 'apiVersion: networking.k8s.io/v1\nkind: Ingress\nspec: {rules: [{host: app.example.test}]}\n';
const service = 'apiVersion: v1\nkind: Service\nspec: {type: NodePort, ports: [{port: 5432}]}\n';
const cases = [
  ['auditor', 'privileged predicate', "isEnabled(get(sc, 'privileged'))", "prop(sc, 'privileged') === false",
    finding(replace('privileged: false', 'privileged: true'), 'KG-001')],
  ['auditor', 'root UID precedence', 'if (scalar(uid) === 0 || scalar(nonroot) !== true)', 'if (scalar(nonroot) !== true)',
    finding(replace('privileged: false', 'privileged: false\n      runAsUser: 0'), 'KG-002')],
  ['auditor', 'require nonroot', 'scalar(uid) === 0 || scalar(nonroot) !== true', 'scalar(uid) === 0',
    finding(pod, 'KG-002')],
  ['auditor', 'escalation must be false', "prop(sc, 'allowPrivilegeEscalation') !== false", "prop(sc, 'allowPrivilegeEscalation') === true",
    finding(pod, 'KG-003')],
  ['auditor', 'each host namespace', "['hostNetwork', 'hostPID', 'hostIPC']", "['hostNetwork', 'hostPID']",
    finding(replace('spec:', 'spec:\n  hostIPC: true'), 'KG-004')],
  ['auditor', 'host volume enumeration', "items(get(pod, 'volumes'))", '[]',
    finding(replace('spec:', 'spec:\n  volumes: [{hostPath: {path: /etc}}]'), 'KG-005')],
  ['auditor', 'dangerous capability set', "'NET_RAW', 'SYS_PTRACE'", "'NET_RAW'",
    finding(replace('drop: [ALL]', 'drop: [ALL], add: [SYS_PTRACE]'), 'KG-006')],
  ['auditor', 'capability drop must include ALL', "if (!stringItems(get(caps, 'drop')).includes('ALL'))", 'if (false)',
    finding(replace('drop: [ALL]', 'drop: [NET_RAW]'), 'KG-006')],
  ['auditor', 'root filesystem must be read-only', "prop(sc, 'readOnlyRootFilesystem') !== true", "prop(sc, 'readOnlyRootFilesystem') === false",
    finding(pod, 'KG-007')],
  ['auditor', 'inherit pod seccomp', "inherited(sc, podSC, 'seccompProfile')", "get(sc, 'seccompProfile')",
    no(secured, 'KG-008')],
  ['auditor', 'reject Unconfined', "['RuntimeDefault', 'Localhost']", "['RuntimeDefault', 'Localhost', 'Unconfined']",
    finding(replace('RuntimeDefault', 'Unconfined'), 'KG-008')],
  ['auditor', 'mutable latest tag', '|| /:latest$/i.test(name)', '',
    finding(pod, 'KG-009')],
  ['auditor', 'ignore registry port for image tagging', "image.slice(image.lastIndexOf('/') + 1)", 'image',
    finding(pod.replace('example:latest', 'registry.test:5000/app'), 'KG-009')],
  ['auditor', 'both resource sections', "['limits', 'requests'].some", "['requests'].some",
    finding(replace('limits: {cpu: 100m, memory: 128Mi}', 'limits: {cpu: 100m}'), 'KG-010')],
  ['auditor', 'require memory as well as CPU', "['cpu', 'memory'].some", "['cpu'].some",
    finding(replace('cpu: 50m, memory: 64Mi', 'cpu: 50m'), 'KG-010')],
  ['auditor', 'readiness is required', "['livenessProbe', 'readinessProbe']", "['livenessProbe']",
    finding(workload('Deployment', container + '  livenessProbe: {tcpSocket: {port: 80}}\n'), 'KG-011')],
  ['auditor', 'RBAC verbs are audited', "['verbs', 'resources', 'apiGroups']", "['resources', 'apiGroups']",
    finding(rbac, 'KG-012')],
  ['auditor', 'cluster-admin grants are audited', "prop(get(root, 'roleRef'), 'name') === 'cluster-admin'", 'false',
    finding('apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nroleRef: {name: cluster-admin}\n', 'KG-012')],
  ['auditor', 'literal environment secret finding', 'if (literal && suspicious)', 'if (false)',
    finding(credential, 'KG-013')],
  ['auditor', 'finding redacts credential', "issue(13, keyLine(env, 'value'));", "issue(13, keyLine(env, 'value'), value);",
    ({ audit }) => !JSON.stringify(audit(credential)).includes(token)],
  ['auditor', 'default token automount', "prop(pod, 'automountServiceAccountToken') !== false", "prop(pod, 'automountServiceAccountToken') === true",
    finding(pod, 'KG-014')],
  ['auditor', 'Ingress requires TLS', '!tls.length ||', 'tls.length &&',
    finding(ingress, 'KG-015')],
  ['auditor', 'NodePort target exposure', "prop(spec, 'type') === 'NodePort'", "prop(spec, 'type') === 'ClusterIP'",
    finding(service, 'KG-015')],
  ['auditor', 'CronJob template traversal', "get(get(spec, 'jobTemplate'), 'spec')", 'spec',
    finding(workload('CronJob', 'hostNetwork: true\n' + container), 'KG-004')],
  ['auditor', 'init container traversal', "['containers', 'initContainers', 'ephemeralContainers']", "['containers', 'ephemeralContainers']",
    finding(pod + '  initContainers: [{name: init, securityContext: {privileged: true}}]\n', 'KG-001')],
  ['auditor', 'ephemeral container traversal', "['containers', 'initContainers', 'ephemeralContainers']", "['containers', 'initContainers']",
    finding(pod + '  ephemeralContainers: [{name: temp, securityContext: {privileged: true}}]\n', 'KG-001')],
  ['auditor', 'next-line ignores use the next line', 'nextLineIgnore.set(line + 1, new Set(ids))', 'nextLineIgnore.set(line, new Set(ids))',
    no(pod.replace('  - name:', '  # kubeguard-disable-next-line KG-007\n  - name:'), 'KG-007')],
  ['auditor', 'file ignores are applied', 'ids.forEach((id) => ignore.add(id))', 'ids.forEach(() => {})',
    no('# kubeguard-disable-file KG-014\n' + pod, 'KG-014')],
  ['auditor', 'invalid YAML cannot be ignored', 'if (num !== 0 && (ignore.has(id) || nextLineIgnore.get(line)?.has(id)))', 'if (ignore.has(id) || nextLineIgnore.get(line)?.has(id))',
    finding('broken: [\n', 'KG-000', { ignoreRules: ['KG-000'] })],
  ['yaml-parser', 'multi-document separators', 'const separator = /^(---|\\.\\.\\.)(?=[ \\t]|$)/.exec(raw);', 'const separator = null;',
    ({ parseYaml }) => parseYaml(pod + '---\n' + rbac).documents.length === 2],
  ['yaml-parser', 'duplicate key rejection', 'if (Object.hasOwn(map, key)) fail', 'if (false) fail',
    ({ parseYaml }) => parseYaml('x: a\nx: b\n').errors[0]?.line === 2],
  ['yaml-parser', 'literal scalar line breaks', "match[1] === '|' || !curr", 'false || !curr',
    ({ parseYaml, get, scalar }) => scalar(get(parseYaml('x: |-\n  one\n  two\n').documents[0], 'x')) === 'one\ntwo'],
  ['yaml-parser', 'quoted wildcard preserved', "if (quote !== \"'\" || this.peek() !== \"'\") return result;", "if (quote !== \"'\" || this.peek() !== \"'\") return '';",
    ({ parseYaml, get, scalar }) => scalar(get(parseYaml('x: "*"\n').documents[0], 'x')) === '*'],
  ['pro-features', 'syntax result gates planner', 'if (auditResult?.syntaxErrors > 0 ||', 'if (false ||',
    ({ planFixes }) => planFixes(pod, { syntaxErrors: 1 }) === ''],
  ['pro-features', 'planned diff redacts source', '...hunks,', "...hunks, yamlText,",
    ({ planFixes }) => !planFixes(credential, normalAudit(credential)).includes(token)],
  ['pro-features', 'CSV formula escape', 'text = "\'" + text;', 'text = text;',
    ({ csvCell }) => csvCell('=1+2') === '"\'=1+2"'],
  ['pro-features', 'Markdown table and HTML escape', '.replace(/[&<>"\'\\\\|#()[\\]!*_~\\x60]/g, (char) => \'&#\' + char.charCodeAt(0) + \';\')', '',
    ({ markdownCell }) => markdownCell('x|<a>') === 'x&#124;&#60;a&#62;'],
  ['pro-features', 'SARIF one-based source positions', 'startLine: line', 'startLine: line - 1',
    ({ exportSarif }) => JSON.parse(exportSarif(normalAudit(rbac))).runs[0].results[0].locations[0].physicalLocation.region.startLine === 6],
];

for (const [file, name, before, after, check] of cases) {
  test('MUTATION KILLED: ' + name, () => {
    assert.equal(check(load(file)), true, 'baseline must satisfy the assertion');
    assert.equal(check(load(file, before, after)), false, 'mutant must violate the assertion');
  });
}
