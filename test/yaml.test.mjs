import test from 'node:test';
import assert from 'node:assert/strict';
import { parseYaml, get, scalar, items, keyLine } from '../src/core/yaml-parser.js';
import { audit } from '../src/core/auditor.js';
import { pod, rbac } from './fixtures.mjs';

const root = (yaml) => {
  const parsed = parseYaml(yaml);
  assert.deepEqual(parsed.errors, []);
  return parsed.documents[0];
};

for (const [label, text, value] of [
  ['bool false', 'false', false], ['bool true mixed case', 'TRUE', true],
  ['null keyword', 'null', null], ['null marker', '~', null],
  ['empty', '', null], ['decimal', '-12', -12], ['zero with leading zeros', '00', 0],
  ['decimal exponent', '1.25e2', 125], ['hexadecimal', '0x7f', 127], ['octal', '+0o17', 15],
  ['literal star', "'*'", '*'], ['single quoted escape', "'it''s set'", "it's set"],
  ['escaped tab', '"x\\ty"', 'x\ty'], ['emoji escape', '"\\U0001F642"', '🙂'],
  ['double quote escape', '"say \\"yes\\""', 'say "yes"'],
  ['YAML special escapes', '"\\a\\L\\P\\N\\_"', '\x07\u2028\u2029\x85\xa0'],
  ['Kubernetes quantity', '100m', '100m'], ['bare word with hash', 'abc#def', 'abc#def'],
  ['quoted colon and hash', '"a: b #!"', 'a: b #!'], ['registry port', 'registry:5000/app:stable', 'registry:5000/app:stable'],
  ['plain day', '2026-12-14', '2026-12-14'],
]) {
  test('YAML scalar ' + label, () => assert.equal(scalar(get(root('test: ' + text + '\n'), 'test')), value));
}

for (const [header, body, result] of [
  ['|', '  first\n  second\n', 'first\nsecond\n'],
  ['|-', '  first\n  second\n\n', 'first\nsecond'],
  ['|+', '  first\n\n', 'first\n\n'],
  ['|2', '  # not a comment\n', '# not a comment\n'],
  ['>2-', '  first\n  second\n', 'first second'],
  ['>-', '  first\n\n  second\n', 'first\nsecond'],
  ['>-2', '  first\n    code\n  second\n', 'first\n  code\nsecond'],
  ['|', '  without-final-newline', 'without-final-newline'],
  ['>', '  \n', ''],
]) {
  test('YAML block scalar ' + JSON.stringify([header, body]), () => {
    assert.equal(scalar(get(root('key: ' + header + '\n' + body), 'key')), result);
  });
}

test('flow objects and sequences capture key and leaf line numbers', () => {
  const doc = root('things: {\n  list: [one,\n    { value: "two" }, # value comment\n    three,],\n}\n');
  const list = get(get(doc, 'things'), 'list');
  const mapped = items(list)[1];
  assert.equal(keyLine(get(doc, 'things'), 'list'), 2);
  assert.equal(keyLine(mapped, 'value'), 3);
  assert.equal(scalar(get(mapped, 'value')), 'two');
  assert.equal(items(list)[2].line, 4);
});

test('YAML indentless sequence plus nested maps', () => {
  const doc = root('root:\n  items:\n  - item: first\n    deep:\n    - second\n  after: true\n');
  const nested = get(doc, 'root');
  const item = items(get(nested, 'items'))[0];
  assert.equal(scalar(items(get(item, 'deep'))[0]), 'second');
  assert.equal(keyLine(item, 'deep'), 4);
  assert.equal(scalar(get(nested, 'after')), true);
});

test('nested sequence in compact form', () => {
  const doc = root('pairs:\n- - one\n  - two\n- - three\n');
  assert.deepEqual(items(get(doc, 'pairs')).map((n) => items(n).map(scalar)), [['one', 'two'], ['three']]);
});

test('quoted YAML keys and prototype-shaped names are literal', () => {
  const doc = root('"quoted:key": yes\n__proto__: {constructor: safe}\n');
  assert.equal(scalar(get(doc, 'quoted:key')), 'yes');
  assert.equal(scalar(get(get(doc, '__proto__'), 'constructor')), 'safe');
  assert.equal(get(doc, 'toString'), undefined);
});

test('CRLF, BOM, comments and document end markers', () => {
  const parsed = parseYaml(('\uFEFF# leading\n---\n' + pod + '... # end\n# gap\n---\n' + rbac).replaceAll('\n', '\r\n'));
  assert.deepEqual(parsed.errors, []);
  assert.deepEqual(parsed.documents.map((doc) => doc.document), [1, 2]);
  assert.equal(keyLine(parsed.documents[0], 'kind'), 4);
  assert.deepEqual(parsed.comments.map((c) => c.text), ['leading', 'end', 'gap']);
});

test('document start can precede an inline mapping', () => {
  const doc = root('--- {apiVersion: v1, kind: ConfigMap, metadata: {name: first}}\n...\n');
  assert.equal(scalar(get(doc, 'kind')), 'ConfigMap');
});

test('document-like lines indented inside block scalars stay literal', () => {
  const doc = root('value: |\n  ---\n  ...\n  # kubeguard-disable-file KG-001\n');
  assert.equal(scalar(get(doc, 'value')), '---\n...\n# kubeguard-disable-file KG-001\n');
  assert.deepEqual(parseYaml('value: |\n  # fake\n# actual\n').comments, [{ line: 3, text: 'actual' }]);
});

test('malformed document does not hide the next valid resource or its document number', () => {
  const result = audit('apiVersion: [\n---\n' + rbac);
  assert.equal(result.syntaxErrors, 1);
  assert.equal(result.findings.find((f) => f.ruleId === 'KG-012').document, 2);
});

for (const [label, text, line] of [
  ['duplicate block key', 'top:\n  key: a\n  key: b\n', 3],
  ['duplicate flow key', 'x: {key: one,\n  key: two}\n', 2],
  ['unclosed array', 'top:\n  key: [ok,\n    hidden\n', 3],
  ['mismatched flow delimiter', 'x: [ok,\n  }', 2],
  ['bad Unicode escape', 'x: "\\U00110000"\n', 1],
  ['surrogate Unicode escape', 'x: "\\uD900"\n', 1],
  ['unknown escape', 'x: "\\q"\n', 1],
  ['truncated quote', 'key: "truncated\n', 1],
  ['bad indentation', 'x:\n  a: 1\n   b: 2\n', 3],
  ['tab indentation', 'x:\n\tindented: true\n', 2],
  ['no flow comma', 'x: [one "two"] and-many\n', 1],
  ['bad literal header', 'key: |0\n  contents\n', 1],
  ['trailing document marker text', 'a: b\n... unexpected\n', 2],
  ['implicit document after explicit end', 'a: b\n...\nc: d\n', 3],
  ['anchor', 'key: &data thing\n', 1],
  ['alias', 'key: *data\n', 1],
  ['merge', '<<: {rules: target}\n', 1],
  ['tag', 'key: !!str abc\n', 1],
  ['nul byte', 'hello:\n  key: \x00\n', 2],
  ['dangerous nesting', 'x: ' + '['.repeat(40000), 1],
]) {
  test('YAML error at exact line for ' + label, () => {
    assert.equal(parseYaml(text).errors[0]?.line, line);
  });
}
