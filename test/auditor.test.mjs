import test from 'node:test';
import assert from 'node:assert/strict';
import { audit, RULES } from '../src/core/auditor.js';
import { digest, has, pod, secured, rbac, credential, token, workload, container } from './fixtures.mjs';

test('all 16 rule definitions are present in order', () => {
  assert.deepEqual(Object.keys(RULES), Array.from({ length: 16 }, (_, i) => 'KG-' + String(i).padStart(3, '0')));
});

test('hardened Pod scores 100 A', () => {
  const result = audit(secured);
  assert.equal(result.resourceCount, 1);
  assert.equal(result.score, 100);
  assert.equal(result.grade, 'A');
  assert.deepEqual(result.findings, []);
});

for (const [id, severity, from, to] of [
  ['KG-001', 'Critical', 'privileged: false', 'privileged: true'],
  ['KG-002', 'High', 'privileged: false', 'privileged: false\n      runAsUser: 0'],
  ['KG-003', 'High', 'allowPrivilegeEscalation: false', 'allowPrivilegeEscalation: true'],
  ['KG-004', 'Critical', 'spec:', 'spec:\n  hostIPC: true'],
  ['KG-005', 'Critical', 'spec:', 'spec:\n  volumes: [{name: host, hostPath: {path: /var/run/docker.sock}}]'],
  ['KG-006', 'High', 'drop: [ALL]', 'drop: [ALL], add: [SYS_ADMIN]'],
  ['KG-007', 'Medium', 'readOnlyRootFilesystem: true', 'readOnlyRootFilesystem: false'],
  ['KG-008', 'Medium', 'RuntimeDefault', 'Unconfined'],
  ['KG-009', 'Medium', 'app@sha256:' + digest, 'app:latest'],
  ['KG-010', 'High', 'cpu: 100m, memory: 128Mi', 'cpu: 100m'],
  ['KG-014', 'Low', 'automountServiceAccountToken: false', 'automountServiceAccountToken: true'],
]) {
  test(id + ' classifies the requested configuration', () => {
    const finding = audit(secured.replace(from, to)).findings.find((f) => f.ruleId === id);
    assert.equal(finding?.severity, severity);
    assert.ok(finding.line > 0);
  });
}

for (const kind of ['Pod', 'Deployment', 'StatefulSet', 'DaemonSet', 'Job', 'CronJob', 'ReplicaSet']) {
  test('workload template extraction for ' + kind, () => {
    const report = audit(workload(kind, 'hostPID: true\n' + container));
    assert.equal(report.syntaxErrors, 0);
    assert.equal(report.resourceCount, 1);
    assert.equal(has(report, 'KG-004'), true);
    assert.equal(has(report, 'KG-011'), ['Deployment', 'StatefulSet', 'DaemonSet'].includes(kind));
  });
}

for (const group of ['initContainers', 'ephemeralContainers']) {
  test('CronJob inspects ' + group, () => {
    const report = audit(workload('CronJob', container + group + ':\n- name: extra\n  securityContext: {privileged: true}\n'));
    assert.equal(report.syntaxErrors, 0);
    const findings = report.findings.filter((f) => f.ruleId === 'KG-001');
    assert.equal(findings.length, 1);
    assert.equal(findings[0].line, 13);
  });
}

test('ephemeral containers do not require unsupported resource or probe fields', () => {
  const report = audit(secured + '  ephemeralContainers: [{name: temporary, image: busybox:1.36}]\n');
  assert.equal(has(report, 'KG-010'), false);
  assert.equal(has(report, 'KG-011'), false);
});

test('quoted wildcard is detected for all three RBAC permission dimensions', () => {
  const data = 'kind: ClusterRole\napiVersion: rbac.authorization.k8s.io/v1\nrules:\n- verbs: ["*"]\n  resources: ["*"]\n  apiGroups: ["*"]\n';
  assert.deepEqual(audit(data).findings.map((f) => [f.ruleId, f.line]), [['KG-012', 4], ['KG-012', 5], ['KG-012', 6]]);
});

test('ClusterRoleBinding to cluster-admin is critical', () => {
  const data = 'apiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRoleBinding\nroleRef: {name: cluster-admin, kind: ClusterRole}\n';
  assert.equal(audit(data).findings[0]?.severity, 'Critical');
});

test('least-privilege Role produces no findings', () => {
  assert.deepEqual(audit(rbac.replace('["*"]', '[get, list]')).findings, []);
});

test('list types are traversed', () => {
  const result = audit('apiVersion: v1\nkind: List\nitems:\n- ' + rbac.trimEnd().replaceAll('\n', '\n  ') + '\n');
  assert.equal(result.resourceCount, 1);
  assert.equal(has(result, 'KG-012'), true);
});

test('invalid Pod structure is KG-000 and leaves posture below passing', () => {
  const result = audit('apiVersion: v1\nkind: Pod\nspec: {containers: []}\n');
  assert.equal(result.syntaxErrors, 1);
  assert.ok(result.score <= 59);
  assert.equal(result.grade, 'F');
});

test('missing apiVersion/kind and root sequences are invalid resource documents', () => {
  assert.equal(audit('kind: Pod\n---\n- hello\n---\napiVersion: v1\n').syntaxErrors, 3);
});

test('configured ignores, file directives and per-line directives compose', () => {
  const report = audit('# kubeguard-disable-file KG-014, KG-010\n' +
    pod.replace('  - name: main', '  # kubeguard-disable-next-line KG-007\n  - name: main'), { ignoreRules: ['KG-002'] });
  for (const id of ['KG-014', 'KG-010', 'KG-007', 'KG-002']) assert.equal(has(report, id), false);
  assert.equal(has(report, 'KG-003'), true);
});

test('disable-next-line does not jump blank lines', () => {
  const data = secured.replace('      readOnlyRootFilesystem: true', '      # kubeguard-disable-next-line KG-007\n\n      readOnlyRootFilesystem: false');
  assert.equal(has(audit(data), 'KG-007'), true);
});

test('syntax diagnostics cannot be suppressed', () => {
  assert.equal(audit('# kubeguard-disable-file KG-000\nkey: ["oops"\n', { ignoreRules: ['KG-000'] }).syntaxErrors, 1);
});

test('directives hidden in quotes or literal scalars do not suppress findings', () => {
  const data = credential.replace(token, '"# kubeguard-disable-file KG-013"') +
    '    args:\n    - |-\n      # kubeguard-disable-file KG-009\n';
  const result = audit(data);
  assert.equal(result.syntaxErrors, 0);
  assert.equal(has(result, 'KG-013'), true);
  assert.equal(has(result, 'KG-009'), true);
});

test('container overrides inherited root and seccomp safeguards', () => {
  const report = audit(secured.replace('privileged: false', 'privileged: false\n      runAsNonRoot: false\n      seccompProfile: {type: Unconfined}'));
  assert.equal(has(report, 'KG-002'), true);
  assert.equal(has(report, 'KG-008'), true);
});

test('Localhost seccomp is accepted', () => {
  assert.equal(has(audit(secured.replace('type: RuntimeDefault', 'type: Localhost, localhostProfile: profile.json')), 'KG-008'), false);
});

test('image digest overrides latest tag', () => {
  assert.equal(has(audit(secured.replace('app@', 'app:latest@')), 'KG-009'), false);
});

test('untagged image after registry port and bad digest are mutable', () => {
  for (const image of ['registry:5000/app', 'registry:5000/app@sha256:beef']) {
    assert.equal(has(audit(pod.replace('example:latest', image)), 'KG-009'), true);
  }
});

test('health checks are audited separately on long-running application containers', () => {
  const result = audit(workload('Deployment', container + '  livenessProbe: {tcpSocket: {port: 8080}}\n'));
  const probes = result.findings.filter((f) => f.ruleId === 'KG-011');
  assert.equal(probes.length, 1);
  assert.match(probes[0].message, /readinessProbe/);
});

test('literal credential is redacted from the whole audit result', () => {
  const result = audit(credential);
  assert.equal(has(result, 'KG-013'), true);
  assert.equal(JSON.stringify(result).includes(token), false);
});

test('SecretKeyRef and a pure environment reference are accepted', () => {
  const reference = credential.replace('value: ' + token, 'valueFrom: {secretKeyRef: {name: app, key: token}}');
  assert.equal(has(audit(reference), 'KG-013'), false);
  assert.equal(has(audit(credential.replace(token, '$(EXISTING_TOKEN)')), 'KG-013'), false);
});

test('numeric literal credentials are detected, including zero', () => {
  assert.equal(has(audit(credential.replace(token, '0')), 'KG-013'), true);
});

test('connection URI credentials under neutral env names are detected', () => {
  const input = credential.replace('SERVICE_TOKEN', 'DATABASE_URL').replace(token, 'postgres://user:pass@example.test/db');
  assert.equal(has(audit(input), 'KG-013'), true);
});

for (const [label, spec, insecure] of [
  ['unsecured', '  rules: [{host: app.example.test}]\n', true],
  ['TLS for host', '  rules: [{host: app.example.test}]\n  tls: [{hosts: [app.example.test], secretName: cert}]\n', false],
  ['single-level wildcard', '  rules: [{host: app.example.test}]\n  tls: [{hosts: ["*.example.test"]}]\n', false],
  ['wildcard must cover the level', '  rules: [{host: a.b.example.test}]\n  tls: [{hosts: ["*.example.test"]}]\n', true],
  ['mismatched host', '  rules: [{host: app.example.test}]\n  tls: [{hosts: [other.example.test]}]\n', true],
]) {
  test('Ingress TLS ' + label, () => {
    const data = 'apiVersion: networking.k8s.io/v1\nkind: Ingress\nspec:\n' + spec;
    assert.equal(has(audit(data), 'KG-015'), insecure);
  });
}

for (const [type, port, insecure] of [
  ['NodePort', '{port: 5432, nodePort: 30432}', true],
  ['NodePort', '{port: 80, name: redis}', true],
  ['NodePort', '{port: 80, targetPort: 2375}', true],
  ['NodePort', '{port: 80, targetPort: 8000}', false],
  ['ClusterIP', '{port: 5432}', false],
]) {
  test('Service ' + type + ' ' + port, () => {
    const result = audit('apiVersion: v1\nkind: Service\nspec:\n  type: ' + type + '\n  ports: [' + port + ']\n');
    assert.equal(has(result, 'KG-015'), insecure);
  });
}
