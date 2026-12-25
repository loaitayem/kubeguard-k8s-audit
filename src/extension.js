'use strict';

const { randomBytes } = require('node:crypto');
const { audit } = require('./core/auditor');
const { planFixes, exportSarif, exportCsv, exportMarkdown } = require('./core/pro-features');
const { PolarLicenseClient, checkFeatureAccess, DEFAULT_CHECKOUT_URL } = require('./core/license');

const secrets = Object.freeze({ key: 'polar.key', record: 'polar.grant.v2', mac: 'polar.cache-secret.v2' });
const looksLikeManifest = /(?:^|[\n{,])[ \t]*(?:['"]?(?:apiVersion|kind)['"]?)[ \t]*:/;
const reportTypes = Object.freeze([
  { label: 'SARIF 2.1.0', language: 'json', render: exportSarif },
  { label: 'CSV', language: 'csv', render: exportCsv },
  { label: 'Markdown', language: 'markdown', render: exportMarkdown },
]);

function activate(context, api = require('vscode'), makeClient = (options) => new PolarLicenseClient(options)) {
  const { commands, workspace, window, Diagnostic, Range, DiagnosticSeverity } = api;
  const diagnostics = api.languages.createDiagnosticCollection('kubeguard');
  const timers = new Map();
  const severity = {
    Error: DiagnosticSeverity.Error, Critical: DiagnosticSeverity.Error,
    High: DiagnosticSeverity.Warning, Medium: DiagnosticSeverity.Warning, Low: DiagnosticSeverity.Information,
  };
  const settings = (doc) => workspace.getConfiguration('kubeguard', doc.uri);
  const isYaml = (doc) => doc?.languageId === 'yaml' || /\.ya?ml$/i.test(doc?.uri.path ?? '');
  const check = (doc, text) => audit(text, { ignoreRules: settings(doc).get('ignoreRules') });

  function display(doc, result) {
    diagnostics.set(doc.uri, result.findings.map((finding) => {
      const index = Math.max(0, Math.min(finding.line - 1, doc.lineCount - 1));
      const line = doc.lineAt(index);
      const diagnostic = new Diagnostic(new Range(index, line.firstNonWhitespaceCharacterIndex, index, line.text.length),
        finding.message, severity[finding.severity]);
      diagnostic.code = finding.ruleId;
      diagnostic.source = 'ManifestLantern';
      return diagnostic;
    }));
  }

  function stop(doc) {
    const id = doc.uri.toString();
    clearTimeout(timers.get(id));
    timers.delete(id);
  }

  function schedule(doc) {
    stop(doc);
    if (!isYaml(doc)) return;
    const id = doc.uri.toString();
    timers.set(id, setTimeout(() => {
      timers.delete(id);
      if (doc.isClosed) return;
      const text = doc.getText();
      if (settings(doc).get('autoAudit') !== false && looksLikeManifest.test(text)) display(doc, check(doc, text));
      else diagnostics.delete(doc.uri);
    }, 220));
  }

  const store = context.secrets;
  let clientPromise;
  let licenseQueue = Promise.resolve();
  const configured = makeClient({}).configured();
  function client() {
    clientPromise ??= (async () => {
      let material = await store.get(secrets.mac);
      if (!/^[a-f\d]{64}$/.test(material ?? '')) {
        material = randomBytes(32).toString('hex');
        await store.store(secrets.mac, material);
      }
      return makeClient({
        cacheSecret: Buffer.from(material, 'hex'),
        storage: {
          read: async () => JSON.parse(await store.get(secrets.record) ?? 'null'),
          write: (value) => store.store(secrets.record, JSON.stringify(value)),
          clear: () => store.delete(secrets.record),
        },
      });
    })().catch((error) => {
      clientPromise = undefined;
      throw error;
    });
    return clientPromise;
  }

  function licenseAction(run) {
    const result = licenseQueue.then(run);
    licenseQueue = result.catch(() => {});
    return result;
  }

  function register(name, handler) {
    context.subscriptions.push(commands.registerCommand('kubeguard.' + name, async () => {
      try { return await handler(); }
      catch { return window.showErrorMessage('ManifestLantern could not complete the command.'); }
    }));
  }

  function currentYaml() {
    const doc = window.activeTextEditor?.document;
    if (isYaml(doc)) return doc;
    window.showInformationMessage('Open a Kubernetes YAML manifest to use ManifestLantern.');
    return undefined;
  }

  async function authorize(feature) {
    if (!configured) {
      window.showInformationMessage('ManifestLantern Pro license validation is unconfigured in this build.');
      return false;
    }
    return licenseAction(async () => {
      const key = await store.get(secrets.key);
      const state = key ? await (await client()).ensureFresh(key) : undefined;
      if (checkFeatureAccess(feature, state).allowed) return true;
      window.showInformationMessage('This command requires an active ManifestLantern Pro license.');
      return false;
    });
  }

  async function present(language, content) {
    const doc = await workspace.openTextDocument({ language, content });
    return window.showTextDocument(doc, { preview: false });
  }

  register('auditActive', () => {
    const doc = currentYaml();
    if (!doc) return;
    const result = check(doc, doc.getText());
    display(doc, result);
    if (!result.resourceCount && !result.syntaxErrors) return window.showInformationMessage('No Kubernetes resources found.');
    return window.showInformationMessage('ManifestLantern score ' + result.score + '/100 (' + result.grade + ')' +
      ' · ' + result.findings.length + ' findings · ' + result.syntaxErrors + ' invalid YAML or structure');
  });

  register('previewFixDiff', async () => {
    const doc = currentYaml();
    if (!doc || !await authorize('previewFixDiff')) return;
    const text = doc.getText();
    const result = check(doc, text);
    if (result.syntaxErrors) return window.showInformationMessage('Resolve invalid YAML or resource structure before generating a hardening diff.');
    const diff = planFixes(text, result);
    return diff ? present('diff', diff) : window.showInformationMessage('No safe insertion-only hardening edits found.');
  });

  register('exportReport', async () => {
    const doc = currentYaml();
    if (!doc || !await authorize('exportReport')) return;
    const format = await window.showQuickPick(reportTypes, { placeHolder: 'Select a ManifestLantern report format' });
    if (format) return present(format.language, format.render(check(doc, doc.getText())));
  });

  register('enterLicense', async () => {
    if (!configured) return window.showInformationMessage('ManifestLantern Pro license validation is unconfigured in this build.');
    const key = await window.showInputBox({ title: 'ManifestLantern Pro license key', password: true, ignoreFocusOut: true });
    if (!key?.trim()) return;
    return licenseAction(async () => {
      const state = await (await client()).validate(key);
      if (!checkFeatureAccess('exportReport', state).allowed) return window.showInformationMessage('ManifestLantern could not activate this license.');
      await store.store(secrets.key, key.trim());
      return window.showInformationMessage('ManifestLantern Pro is active.');
    });
  });

  register('clearLicense', () => licenseAction(async () => {
    await store.delete(secrets.key);
    if (clientPromise) await (await client()).clear();
    await store.delete(secrets.record);
    await store.delete(secrets.mac);
    clientPromise = undefined;
    return window.showInformationMessage('ManifestLantern Pro license cleared.');
  }));

  register('openCheckout', () => {
    if (!configured || DEFAULT_CHECKOUT_URL.includes('PLACEHOLDER')) {
      return window.showInformationMessage('ManifestLantern Pro checkout is unconfigured in this build.');
    }
    return api.env.openExternal(api.Uri.parse(DEFAULT_CHECKOUT_URL));
  });

  context.subscriptions.push(
    diagnostics,
    workspace.onDidOpenTextDocument(schedule),
    workspace.onDidChangeTextDocument(({ document }) => schedule(document)),
    workspace.onDidCloseTextDocument((doc) => { stop(doc); diagnostics.delete(doc.uri); }),
    workspace.onDidChangeConfiguration((event) => {
      if (event.affectsConfiguration('kubeguard')) workspace.textDocuments.forEach(schedule);
    }),
    { dispose: () => { for (const timer of timers.values()) clearTimeout(timer); timers.clear(); } },
  );
  workspace.textDocuments.forEach(schedule);
}

module.exports = { activate };
