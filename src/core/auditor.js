'use strict';

const { parseYaml, get, items, scalar, keyLine } = require('./yaml-parser');

const metadata = [
  ['Error', 'Invalid Kubernetes YAML', 'Correct the syntax or resource structure before auditing this document.'],
  ['Critical', 'Privileged container', 'Remove privileged mode unless the workload explicitly requires full host privileges.'],
  ['High', 'Container may run as root', 'Run with a nonzero UID and require runAsNonRoot in the effective security context.'],
  ['High', 'Privilege escalation allowed', 'Set allowPrivilegeEscalation to false on the container.'],
  ['Critical', 'Host namespace sharing', 'Remove hostNetwork, hostPID or hostIPC access when the workload can run in isolated namespaces.'],
  ['Critical', 'Host filesystem mounted', 'Use a dedicated volume instead of mounting a hostPath.'],
  ['High', 'Broad Linux capabilities', 'Drop ALL capabilities and add back only the minimum capabilities the container needs.'],
  ['Medium', 'Writable root filesystem', 'Set readOnlyRootFilesystem to true and give the workload dedicated writable volumes as needed.'],
  ['Medium', 'Missing effective seccomp profile', 'Set seccompProfile.type to RuntimeDefault or an approved Localhost profile.'],
  ['Medium', 'Mutable image reference', 'Pin an immutable SHA-256 digest or select a release tag in place of latest.'],
  ['High', 'Incomplete CPU and memory resources', 'Set both CPU and memory in requests and limits.'],
  ['Medium', 'Missing health probe', 'Define liveness and readiness probes for long-running application containers.'],
  ['Critical', 'Overbroad RBAC grant', 'List the required verbs, resources and API groups explicitly and avoid a cluster-admin binding.'],
  ['Critical', 'Hardcoded environment credential', 'Remove the literal credential and use valueFrom.secretKeyRef or an approved secret provider.'],
  ['Low', 'Service account token automount enabled', 'Set automountServiceAccountToken to false if the workload does not use the Kubernetes API.'],
  ['Medium', 'Insecure network exposure', 'Configure Ingress TLS for each routed host or review sensitive ports exposed through NodePort.'],
];

const RULES = Object.freeze(Object.fromEntries(metadata.map(([severity, title, help], index) => {
  const id = 'KG-' + String(index).padStart(3, '0');
  return [id, Object.freeze({ id, severity, title, help })];
})));

const weights = Object.freeze({ Error: 30, Critical: 20, High: 10, Medium: 5, Low: 2 });
const templates = new Set(['Deployment', 'StatefulSet', 'DaemonSet', 'Job', 'ReplicaSet']);
const longRunning = new Set(['Deployment', 'StatefulSet', 'DaemonSet']);
const dangerousCapabilities = new Set([
  'SYS_ADMIN', 'NET_ADMIN', 'ALL', 'NET_RAW', 'SYS_PTRACE', 'SYS_MODULE', 'BPF',
  'DAC_READ_SEARCH', 'SYS_RAWIO', 'SYS_TIME', 'SYS_BOOT', 'MAC_ADMIN', 'MAC_OVERRIDE',
]);
const sensitivePorts = new Set([21, 22, 23, 2375, 2376, 2379, 2380, 3306, 3389, 5432, 5672, 5900, 6379, 6443, 8080, 9200, 9300, 10250, 11211, 27017]);
const portsByName = /(?:^|[-_])(?:admin|debug|database|postgres|mysql|redis|mongo|ssh|rdb|rpc|etcd)(?:$|[-_])/i;
const credentialName = /(?:password|passwd|passphrase|pwd|secret|token|credential|(?:^|[_-])pass(?:$|[_-])|(?:api|auth|access|private|signing|encryption|client|account)[_-]?key)/i;
const referenceName = /(?:^|[_-])(?:file|path|url|uri|name|ref|dir)$/i;
const credentialValue = /^(?:Bearer\s+\S+|eyJ[\w-]+\.[\w-]+\.[\w-]+|[a-z][a-z\d+.-]*:\/\/[^/\s:@]+:[^@\s]+@)/i;
const providerToken = /^(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[\w-]{10,}|sk_live_\w{10,})$/;

const prop = (obj, key) => scalar(get(obj, key));
const inherited = (local, parent, key) => get(local, key) ?? get(parent, key);
const lineOf = (obj, key, fallback) => get(obj, key) ? keyLine(obj, key) : fallback;
const nonempty = (value) => typeof value === 'string' && value.trim() !== '';
const isMapping = (obj) => obj?.type === 'map';
const isNonNull = (node) => node !== undefined && scalar(node) !== null;
const hasSetting = (obj, key) => get(obj, key) !== undefined;
const stringItems = (obj) => items(obj).map(scalar).filter((value) => typeof value === 'string');
const grade = (score) => score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 60 ? 'D' : 'F';
const windows = (spec) => prop(get(spec, 'os'), 'name') === 'windows';

function isEnabled(node) {
  const value = scalar(node);
  // YAML 1.1 boolean aliases apply to plain scalars in these boolean fields.
  return value === true || (typeof value === 'string' && (node.form === 'block' || node.form === 'flow') &&
    /^(?:y|yes|on)$/i.test(value));
}

function audit(yamlText, options = {}) {
  return analyze(yamlText, options).result;
}

function analyze(yamlText, options = {}) {
  const parsed = parseYaml(yamlText);
  const findings = [];
  const fixes = [];
  const optionIgnores = Array.isArray(options?.ignoreRules) ? options.ignoreRules : [];
  const ignore = new Set(optionIgnores.filter((id) => Object.hasOwn(RULES, id)));
  const nextLineIgnore = new Map();
  for (const { line, text } of parsed.comments) {
    const directive = /^kubeguard-disable-(file|next-line)\s+((?:KG-\d{3})(?:[\s,]+KG-\d{3})*)\s*$/.exec(text);
    if (!directive) continue;
    const ids = directive[2].split(/[\s,]+/);
    if (directive[1] === 'file') ids.forEach((id) => ignore.add(id));
    else nextLineIgnore.set(line + 1, new Set(ids));
  }
  const emit = (num, line, document, message) => {
    const id = 'KG-' + String(num).padStart(3, '0');
    if (num !== 0 && (ignore.has(id) || nextLineIgnore.get(line)?.has(id))) return false;
    const { severity, title, help } = RULES[id];
    findings.push({ ruleId: id, severity, title, help, message: message ?? title, line, document });
    return true;
  };
  for (const error of parsed.errors) emit(0, error.line, error.document, error.message);
  let resourceCount = 0;

  function inspect(root, document, depth = 0) {
    const issue = (num, line, message) => emit(num, line, document, message);
    const kind = prop(root, 'kind');
    const apiVersion = prop(root, 'apiVersion');
    if (!isMapping(root) || !nonempty(kind) || !nonempty(apiVersion)) {
      issue(0, !nonempty(apiVersion) ? keyLine(root, 'apiVersion') : keyLine(root, 'kind'),
        'Expected a Kubernetes mapping with nonempty apiVersion and kind strings.');
      return;
    }
    if (kind === 'List' || kind.endsWith('List') && hasSetting(root, 'items')) {
      const list = get(root, 'items');
      if (list?.type !== 'seq' || depth >= 32) {
        issue(0, keyLine(root, 'items'), 'Expected a Kubernetes items sequence within the supported nesting limit.');
        return;
      }
      for (const child of items(list)) inspect(child, document, depth + 1);
      return;
    }

    resourceCount++;
    const spec = get(root, 'spec');
    const template = kind === 'CronJob' ? get(get(spec, 'jobTemplate'), 'spec') : spec;
    if (kind === 'Pod' || kind === 'CronJob' || templates.has(kind)) {
      const podTemplate = kind === 'Pod' ? root : get(template, 'template');
      const pod = get(podTemplate, 'spec');
      if (!isMapping(pod) || get(pod, 'containers')?.type !== 'seq' || items(get(pod, 'containers')).length === 0) {
        issue(0, pod ? keyLine(pod, 'containers') : (podTemplate?.line ?? template?.line ?? keyLine(root, 'spec')),
          'Expected a pod spec with a nonempty containers sequence.');
      }
      if (isMapping(pod)) inspectPod(pod, kind, issue, fixes);
    }
    if (kind === 'Role' || kind === 'ClusterRole') {
      const rules = get(root, 'rules');
      if (isNonNull(rules) && rules.type !== 'seq') issue(0, keyLine(root, 'rules'), 'Expected a Kubernetes RBAC rules sequence.');
      for (const rule of items(rules)) {
        if (!isMapping(rule)) {
          issue(0, rule.line, 'Expected a Kubernetes RBAC rule mapping.');
          continue;
        }
        for (const key of ['verbs', 'resources', 'apiGroups']) {
          const values = get(rule, key);
          if (isNonNull(values) && values.type !== 'seq') issue(0, keyLine(rule, key), 'Expected a Kubernetes RBAC permission sequence.');
          if (stringItems(values).includes('*')) issue(12, keyLine(rule, key), 'An RBAC rule allows every value in ' + key + '.');
        }
      }
    }
    if (kind === 'ClusterRoleBinding' && prop(get(root, 'roleRef'), 'name') === 'cluster-admin') {
      issue(12, keyLine(get(root, 'roleRef'), 'name'), 'A cluster role binding grants cluster-admin.');
    }
    if (kind === 'Ingress') inspectIngress(spec, root, issue);
    if (kind === 'Service' && prop(spec, 'type') === 'NodePort') {
      for (const port of items(get(spec, 'ports'))) {
        if (['port', 'targetPort', 'nodePort'].some((key) => sensitivePorts.has(prop(port, key))) ||
          ['name', 'targetPort'].some((key) => portsByName.test(String(prop(port, key) ?? '')))) {
          issue(15, get(port, 'nodePort') ? keyLine(port, 'nodePort') : port.line, 'A NodePort Service exposes a sensitive port.');
        }
      }
    }
  }

  parsed.documents.forEach((root) => inspect(root, root.document));
  findings.sort((a, b) => a.line - b.line || a.ruleId.localeCompare(b.ruleId));
  const syntaxErrors = findings.filter((f) => f.ruleId === 'KG-000').length;
  const score = Math.max(0, Math.min(syntaxErrors ? 59 : 100,
    100 - findings.reduce((sum, f) => sum + weights[f.severity], 0)));
  return { result: { findings, syntaxErrors, score, grade: grade(score), resourceCount, ignoreRules: [...ignore] }, fixes };
}

function inspectIngress(spec, root, issue) {
  const tls = items(get(spec, 'tls')).filter(isMapping);
  const hosts = items(get(spec, 'rules')).map((rule) => prop(rule, 'host')).filter(nonempty);
  const covered = tls.flatMap((entry) => stringItems(get(entry, 'hosts')).map((host) => host.toLowerCase()));
  const hasDefaultTls = tls.some((entry) => {
    const hosts = get(entry, 'hosts');
    return !isNonNull(hosts) || (hosts.type === 'seq' && hosts.value.length === 0);
  });
  const matches = (host, pattern) => host === pattern ||
    (pattern.startsWith('*.') && host.slice(host.indexOf('.') + 1) === pattern.slice(2) && host.includes('.'));
  if (!tls.length || (!hasDefaultTls && hosts.some((host) => !covered.some((pattern) => matches(host.toLowerCase(), pattern))))) {
    issue(15, spec ? keyLine(spec, 'tls') : keyLine(root, 'spec'), 'Ingress TLS does not cover every configured route.');
  }
}

function inspectPod(pod, kind, issue, fixes) {
  const podSC = get(pod, 'securityContext');
  if (isNonNull(podSC) && !isMapping(podSC)) issue(0, keyLine(pod, 'securityContext'), 'Expected a pod securityContext mapping.');
  for (const key of ['hostNetwork', 'hostPID', 'hostIPC']) {
    if (isEnabled(get(pod, key))) issue(4, keyLine(pod, key), 'Pod shares the host process, network or IPC namespace.');
  }
  for (const volume of items(get(pod, 'volumes'))) {
    if (hasSetting(volume, 'hostPath')) issue(5, keyLine(volume, 'hostPath'), 'A pod volume gives access to the host filesystem.');
  }
  if (prop(pod, 'automountServiceAccountToken') !== false && issue(14, keyLine(pod, 'automountServiceAccountToken'))) {
    if (!hasSetting(pod, 'automountServiceAccountToken')) fixes.push({ target: pod, fields: ['automountServiceAccountToken: false'] });
  }
  for (const group of ['containers', 'initContainers', 'ephemeralContainers']) {
    const seq = get(pod, group);
    if (isNonNull(seq) && seq.type !== 'seq') issue(0, keyLine(pod, group), 'Expected a Kubernetes container sequence.');
    for (const container of items(seq)) {
      if (!isMapping(container)) issue(0, container.line, 'Expected a Kubernetes container mapping.');
      else inspectContainer(container, pod, podSC, group, kind, issue, fixes);
    }
  }
}

function inspectContainer(container, pod, podSC, group, kind, issue, fixes) {
  const sc = get(container, 'securityContext');
  const at = sc?.line ?? container.line;
  const fields = [];
  if (isNonNull(sc) && !isMapping(sc)) issue(0, keyLine(container, 'securityContext'), 'Expected a container securityContext mapping.');
  if (!windows(pod)) {
    const privileged = isEnabled(get(sc, 'privileged'));
    if (privileged) issue(1, keyLine(sc, 'privileged'));
    const uid = inherited(sc, podSC, 'runAsUser');
    const nonroot = inherited(sc, podSC, 'runAsNonRoot');
    if (scalar(uid) === 0 || scalar(nonroot) !== true) {
      const rootLine = scalar(uid) === 0 ? uid.line : (nonroot?.line ?? at);
      if (issue(2, rootLine) && (!uid || Number.isInteger(scalar(uid)) && scalar(uid) > 0) &&
        !nonroot && !privileged) fields.push('runAsNonRoot: true');
    }
    const caps = get(sc, 'capabilities');
    const added = stringItems(get(caps, 'add')).map((cap) => cap.toUpperCase().replace(/^CAP_/, ''));
    if (prop(sc, 'allowPrivilegeEscalation') !== false || privileged || added.includes('SYS_ADMIN') || added.includes('ALL')) {
      if (issue(3, lineOf(sc, 'allowPrivilegeEscalation', at)) && !hasSetting(sc, 'allowPrivilegeEscalation') &&
        !privileged && !added.includes('SYS_ADMIN') && !added.includes('ALL')) fields.push('allowPrivilegeEscalation: false');
    }
    if (added.some((cap) => dangerousCapabilities.has(cap))) issue(6, keyLine(caps, 'add'), 'Container adds a dangerous Linux capability.');
    if (!stringItems(get(caps, 'drop')).includes('ALL')) issue(6, lineOf(caps, 'drop', caps?.line ?? at), 'Container does not drop ALL Linux capabilities.');
    if (prop(sc, 'readOnlyRootFilesystem') !== true &&
      issue(7, lineOf(sc, 'readOnlyRootFilesystem', at)) &&
      !hasSetting(sc, 'readOnlyRootFilesystem')) fields.push('readOnlyRootFilesystem: true');
    const seccomp = inherited(sc, podSC, 'seccompProfile');
    if (!['RuntimeDefault', 'Localhost'].includes(prop(seccomp, 'type'))) {
      issue(8, seccomp?.line ?? at);
    }
  }
  if (fields.length) fixes.push({ target: sc ?? container, fields, wrap: !sc });

  const image = prop(container, 'image');
  if (nonempty(image) && !/@sha256:[a-f\d]{64}$/i.test(image)) {
    const name = image.slice(image.lastIndexOf('/') + 1);
    if (name.includes('@') || !/:[^:@]+$/.test(name) || /:latest$/i.test(name)) issue(9, keyLine(container, 'image'));
  }
  if (group !== 'ephemeralContainers') {
    const resources = get(container, 'resources');
    const present = (value) => nonempty(value) || typeof value === 'number' && Number.isFinite(value);
    if (['limits', 'requests'].some((section) =>
      ['cpu', 'memory'].some((key) => !present(prop(get(resources, section), key))))) {
      issue(10, lineOf(container, 'resources', container.line));
    }
  }
  if (group === 'containers' && longRunning.has(kind)) {
    for (const probe of ['livenessProbe', 'readinessProbe']) {
      const value = get(container, probe);
      if (!isMapping(value) || !Object.keys(value.value).length) {
        issue(11, lineOf(container, probe, container.line), 'Long-running container is missing its ' + probe + '.');
      }
    }
  }
  for (const env of items(get(container, 'env'))) {
    const name = String(prop(env, 'name') ?? '');
    const value = String(prop(env, 'value') ?? '');
    const literal = value.trim() !== '' && !/^\$\([A-Za-z_][\w.-]*\)$/.test(value);
    const suspicious = credentialValue.test(value) || providerToken.test(value) ||
      (credentialName.test(name) && !referenceName.test(name));
    if (literal && suspicious) {
      issue(13, keyLine(env, 'value'));
    }
  }
}

module.exports = { RULES, audit, auditManifest: audit, analyze };
