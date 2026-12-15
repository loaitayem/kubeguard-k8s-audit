export const digest = 'a'.repeat(64);
export const token = 'synthetic-confidential-example-87b4';
export const secured = [
  'apiVersion: v1',
  'kind: Pod',
  'metadata: {name: demo, namespace: default}',
  'spec:',
  '  automountServiceAccountToken: false',
  '  securityContext: {runAsNonRoot: true, seccompProfile: {type: RuntimeDefault}}',
  '  containers:',
  '  - name: app',
  '    image: registry.example:5000/app@sha256:' + digest,
  '    resources:',
  '      requests: {cpu: 50m, memory: 64Mi}',
  '      limits: {cpu: 100m, memory: 128Mi}',
  '    securityContext:',
  '      privileged: false',
  '      allowPrivilegeEscalation: false',
  '      readOnlyRootFilesystem: true',
  '      capabilities: {drop: [ALL]}',
  '',
].join('\n');
export const pod = [
  'apiVersion: v1',
  'kind: Pod',
  'spec:',
  '  containers:',
  '  - name: main',
  '    image: example:latest',
  '',
].join('\n');
export const credential = pod + '    env:\n    - name: SERVICE_TOKEN\n      value: ' + token + '\n';
export const rbac = 'apiVersion: rbac.authorization.k8s.io/v1\nkind: Role\nrules:\n- apiGroups: [""]\n  resources: [pods]\n  verbs: ["*"]\n';
export const container = 'containers:\n- name: main\n  image: app:latest\n';
export const indent = (text, n) => text.replace(/^(?=.)/gm, ' '.repeat(n));
export function workload(kind, contents = container) {
  const parent = 'apiVersion: apps/v1\nkind: ' + kind + '\nspec:\n';
  if (kind === 'Pod') return parent + indent(contents, 2);
  if (kind === 'CronJob') return parent + '  jobTemplate:\n    spec:\n      template:\n        spec:\n' + indent(contents, 10);
  return parent + '  template:\n    spec:\n' + indent(contents, 6);
}
export const has = (report, id) => report.findings.some((finding) => finding.ruleId === id);
