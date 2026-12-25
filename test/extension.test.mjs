import test from 'node:test';
import assert from 'node:assert/strict';
import { activate } from '../src/extension.js';
import { PolarLicenseClient } from '../src/core/license.js';
import { credential, token, pod } from './fixtures.mjs';

function host({ text = credential, languageId = 'yaml', configured = false, ignoreRules = [] } = {}) {
  const submitted = [];
  const diagnostics = new Map();
  const commands = new Map();
  const events = {};
  const information = [];
  const opened = [];
  const storage = new Map();
  const uri = { path: '/manifest.' + (languageId === 'yaml' ? 'yaml' : 'txt'), toString: () => 'file:///manifest' };
  const lines = text.split('\n');
  const document = {
    uri, languageId, lineCount: lines.length, getText: () => text,
    lineAt: (line) => ({ text: lines[line], firstNonWhitespaceCharacterIndex: lines[line].search(/\S|$/) }),
  };
  const subscribe = (name) => (handler) => { events[name] = handler; return { dispose() {} }; };
  const api = {
    commands: { registerCommand: (id, handler) => { commands.set(id, handler); return { dispose() {} }; } },
    languages: { createDiagnosticCollection: () => diagnostics },
    workspace: {
      textDocuments: [],
      getConfiguration: () => ({ get: (key) => key === 'ignoreRules' ? ignoreRules : true }),
      openTextDocument: async (options) => options,
      onDidOpenTextDocument: subscribe('open'),
      onDidChangeTextDocument: subscribe('change'),
      onDidCloseTextDocument: subscribe('close'),
      onDidChangeConfiguration: subscribe('configure'),
    },
    window: {
      activeTextEditor: { document },
      showInformationMessage: (message) => { information.push(message); },
      showErrorMessage: (message) => assert.fail(message),
      showQuickPick: async (choices) => choices[0],
      showInputBox: async ({ password }) => {
        assert.equal(password, true);
        return 'synthetic-product-license';
      },
      showTextDocument: async (result) => { opened.push(result); },
    },
    Diagnostic: class { constructor(range, message, severity) { Object.assign(this, { range, message, severity }); } },
    Range: class { constructor(startLine, startColumn, endLine, endColumn) {
      Object.assign(this, { startLine, startColumn, endLine, endColumn });
    } },
    DiagnosticSeverity: { Error: 0, Warning: 1, Information: 2 },
  };
  const context = {
    subscriptions: [],
    secrets: {
      get: async (key) => storage.get(key),
      store: async (key, value) => { storage.set(key, value); },
      delete: async (key) => { storage.delete(key); },
    },
  };
  const ids = configured ? {
    organizationId: '12345678-1234-4abc-8123-123456789abc',
    benefitId: '87654321-1234-4def-8123-123456789abc',
  } : {};
  activate(context, api, (config) => new PolarLicenseClient({
    ...config, ...ids, post: async (url, purchase) => {
      submitted.push([url, purchase]);
      return {
        statusCode: 200,
        json: { status: 'granted', organization_id: ids.organizationId, benefit_id: ids.benefitId, expires_at: null },
      };
    },
  }));
  return {
    document, diagnostics, events, information, opened, submitted, storage,
    run: (name) => commands.get('kubeguard.' + name)(),
    dispose: () => context.subscriptions.forEach((entry) => entry.dispose?.()),
  };
}

test('extension command produces line-specific Problems and free score without touching the license path', async () => {
  const app = host();
  await app.run('auditActive');
  const reported = app.diagnostics.get(app.document.uri);
  const secret = reported.find((d) => d.code === 'KG-013');
  assert.equal(secret.range.startLine, 8);
  assert.equal(JSON.stringify(reported).includes(token), false);
  assert.match(app.information[0], /^ManifestLantern score \d+\/100/);
  assert.deepEqual(app.submitted, []);
  assert.equal(app.storage.size, 0);
  app.dispose();
});

test('extension command uses workspace rule configuration', async () => {
  const app = host({ ignoreRules: ['KG-013'] });
  await app.run('auditActive');
  assert.equal(app.diagnostics.get(app.document.uri).some((d) => d.code === 'KG-013'), false);
  app.dispose();
});

test('extension rejects non-YAML active editors', async () => {
  const app = host({ languageId: 'plaintext' });
  await app.run('auditActive');
  assert.equal(app.diagnostics.size, 0);
  assert.match(app.information[0], /Open a Kubernetes YAML manifest/);
  app.dispose();
});

test('extension automatic diagnostics are debounced and removed on document close', async () => {
  const app = host();
  app.events.open(app.document);
  app.events.change({ document: app.document });
  await new Promise((resolve) => setTimeout(resolve, 275));
  assert.ok(app.diagnostics.get(app.document.uri).length > 0);
  app.events.close(app.document);
  assert.equal(app.diagnostics.size, 0);
  app.dispose();
});

test('extension locks all Pro entry points with default placeholders', async () => {
  const app = host();
  for (const cmd of ['enterLicense', 'previewFixDiff', 'exportReport', 'openCheckout']) await app.run(cmd);
  assert.equal(app.information.filter((line) => line.includes('unconfigured')).length, 4);
  assert.deepEqual(app.opened, []);
  assert.deepEqual(app.submitted, []);
  assert.equal(app.storage.size, 0);
  app.dispose();
});

test('configured, licensed host previews the fix and opens report, then locks after removing the key', async () => {
  const app = host({ configured: true });
  await app.run('exportReport');
  assert.equal(app.opened.length, 0);
  await app.run('enterLicense');
  assert.equal(app.submitted.length, 1);
  await Promise.all([app.run('previewFixDiff'), app.run('exportReport')]);
  assert.equal(app.submitted.length, 1);
  assert.deepEqual(app.opened.map((entry) => entry.language).sort(), ['diff', 'json']);
  assert.equal(JSON.stringify(app.opened).includes(token), false);
  await app.run('clearLicense');
  await app.run('exportReport');
  assert.equal(app.storage.size, 0);
  assert.equal(app.opened.length, 2);
  app.dispose();
});

test('configured and licensed host still withholds a malformed input diff', async () => {
  const app = host({ configured: true, text: pod + '---\nmalformed: ["no"\n' });
  await app.run('enterLicense');
  await app.run('previewFixDiff');
  assert.equal(app.opened.length, 0);
  assert.match(app.information.at(-1), /Resolve invalid YAML/);
  app.dispose();
});
