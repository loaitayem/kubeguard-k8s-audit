import test from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_BENEFIT_ID, DEFAULT_ORGANIZATION_ID, DEFAULT_CHECKOUT_URL,
  OFFLINE_GRACE_MS, PolarLicenseClient, checkFeatureAccess, memoryStorage, VALIDATE_URL,
} from '../src/core/license.js';

const organizationId = '12345678-1234-4abc-8123-123456789abc';
const benefitId = '87654321-1234-4def-8123-123456789abc';
const key = 'synthetic-test-key-42';
const initial = Date.UTC(2026, 0, 1);
const grant = {
  status: 'granted', organization_id: organizationId, benefit_id: benefitId, expires_at: null,
};
const ok = { statusCode: 200, json: grant };

function fixture(extra = {}) {
  let timestamp = initial;
  const storage = memoryStorage();
  const options = {
    organizationId, benefitId, storage, machineFingerprint: 'test-machine',
    cacheSecret: Buffer.alloc(32, 7), nowFn: () => timestamp, post: async () => ok, ...extra,
  };
  return {
    client: new PolarLicenseClient(options), options, storage, setTime: (value) => { timestamp = value; },
  };
}

test('shipping defaults are fail-closed and invoke no network adapter', async () => {
  const client = new PolarLicenseClient({ post: async () => assert.fail('network adapter invoked') });
  assert.equal(DEFAULT_ORGANIZATION_ID, 'POLAR_ORG_ID_PLACEHOLDER');
  assert.equal(DEFAULT_BENEFIT_ID, 'POLAR_BENEFIT_ID_PLACEHOLDER');
  assert.match(DEFAULT_CHECKOUT_URL, /POLAR_CHECKOUT_PLACEHOLDER$/);
  assert.equal((await client.ensureFresh(key)).status, 'misconfigured');
});

test('configured benefit and organization are included in the only license request', async () => {
  const { client, storage } = fixture({
    post: async (url, body) => {
      assert.equal(url, VALIDATE_URL);
      assert.deepEqual(body, { key, organization_id: organizationId, benefit_id: benefitId });
      return ok;
    },
  });
  assert.equal((await client.validate(key)).valid, true);
  const record = await storage.read();
  assert.equal(record.version, 2);
  assert.match(record.hmac, /^[a-f\d]{64}$/);
  assert.equal(JSON.stringify(record).includes(key), false);
});

for (const [field, value] of [
  ['organization_id', undefined], ['organization_id', benefitId], ['benefit_id', undefined],
  ['benefit_id', organizationId], ['status', 'revoked'], ['disabled', true], ['disabled', 'false'],
  ['expires_at', 'bad date'], ['expires_at', '2000-01-01T00:00:00Z'], ['expires_at', undefined],
]) {
  test('Polar rejects grant with ' + field + ' = ' + value, async () => {
    const { client, storage } = fixture({ post: async () => ({ statusCode: 200, json: { ...grant, [field]: value } }) });
    assert.equal((await client.validate(key)).valid, false);
    assert.equal(await storage.read(), null);
  });
}

for (const [field, value] of [
  ['version', 1], ['graceUntil', initial + OFFLINE_GRACE_MS + 1000], ['hmac', '0'.repeat(64)],
  ['keyHash', '0'.repeat(64)], ['organizationId', benefitId], ['benefitId', organizationId],
]) {
  test('cache v2 rejects tampered ' + field, async () => {
    const { client, storage } = fixture();
    await client.validate(key);
    const record = await storage.read();
    await storage.write({ ...record, [field]: value });
    assert.equal((await client.getCachedState(key)).valid, false);
  });
}

for (const [field, value] of [
  ['machineFingerprint', 'other-machine'], ['cacheSecret', Buffer.alloc(32, 8)],
  ['organizationId', benefitId], ['benefitId', organizationId],
]) {
  test('cache cannot move across ' + field, async () => {
    const { client, options } = fixture();
    await client.validate(key);
    assert.equal((await new PolarLicenseClient({ ...options, [field]: value }).getCachedState(key)).valid, false);
  });
}

test('offline requires the licensed key and rejects clock rollback and expired grace', async () => {
  const { client, setTime } = fixture();
  await client.validate(key);
  assert.equal((await client.getCachedState(key)).status, 'offline_grace');
  assert.equal((await client.getCachedState('another-key')).valid, false);
  setTime(initial - 1);
  assert.equal((await client.getCachedState(key)).valid, false);
  setTime(initial + OFFLINE_GRACE_MS);
  assert.equal((await client.getCachedState(key)).valid, false);
});

test('a validated cache is only eligible before the granted expiry time', async () => {
  const expiry = initial + 1000;
  const { client, setTime } = fixture({
    post: async () => ({ statusCode: 200, json: { ...grant, expires_at: new Date(expiry).toISOString() } }),
  });
  const state = await client.validate(key);
  assert.equal(checkFeatureAccess('previewFixDiff', state, initial).allowed, true);
  setTime(expiry);
  assert.equal((await client.getCachedState(key)).valid, false);
  assert.equal(checkFeatureAccess('previewFixDiff', state, expiry).allowed, false);
});

for (const statusCode of [200, 302, 400, 401, 403, 404, 422]) {
  test('an invalid or explicit response erases earlier authorization: HTTP ' + statusCode, async () => {
    let response = ok;
    const { client, storage } = fixture({ post: async () => response });
    await client.validate(key);
    response = { statusCode, json: statusCode === 422 ? { detail: [{ msg: key }] } : undefined };
    const rejected = await client.validate(key);
    assert.equal(rejected.valid, false);
    assert.equal(await storage.read(), null);
    assert.equal(JSON.stringify(rejected).includes(key), false);
  });
}

for (const type of ['timeout', 429, 503]) {
  test('a transient failure uses only signed matching cache: ' + type, async () => {
    let transient = false;
    const { client, setTime } = fixture({ post: async () => {
      if (!transient) return ok;
      if (type === 'timeout') throw Error(key);
      return { statusCode: type };
    } });
    await client.validate(key);
    transient = true;
    setTime(initial + 2 * 86400000);
    assert.equal((await client.ensureFresh(key)).status, 'offline_grace');
    const denied = await client.ensureFresh('different-key');
    assert.equal(denied.valid, false);
    assert.equal(JSON.stringify(denied).includes(key), false);
  });
}

test('free audit works without a license and unrecognized commands fail closed', () => {
  for (const feature of ['auditActive', 'diagnostics', 'safetyScore']) {
    assert.equal(checkFeatureAccess(feature).allowed, true);
  }
  for (const feature of ['exportReport', 'previewFixDiff', 'unknown']) {
    assert.equal(checkFeatureAccess(feature).allowed, false);
  }
});
