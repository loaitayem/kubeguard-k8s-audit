'use strict';

const { createHash, createHmac, randomBytes, timingSafeEqual } = require('node:crypto');
const { hostname, platform, arch, userInfo } = require('node:os');

const DEFAULT_ORGANIZATION_ID = 'POLAR_ORG_ID_PLACEHOLDER';
const DEFAULT_CHECKOUT_URL = 'https://polar.sh/checkout/POLAR_CHECKOUT_PLACEHOLDER';
const DEFAULT_BENEFIT_ID = 'POLAR_BENEFIT_ID_PLACEHOLDER';
const VALIDATE_URL = 'https://api.polar.sh/v1/customer-portal/license-keys/validate';
const DAY = 86400000;
const OFFLINE_GRACE_MS = 30 * DAY;
const FREE_FEATURES = Object.freeze(['auditActive', 'diagnostics', 'safetyScore']);
const PRO_FEATURES = Object.freeze(['previewFixDiff', 'exportReport']);
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

const hash = (value) => createHash('sha256').update(value).digest('hex');
const refuse = (status) => ({ valid: false, tier: 'free', status });

function memoryStorage() {
  let record = null;
  return {
    read: async () => record,
    write: async (next) => { record = next; },
    clear: async () => { record = null; },
  };
}

function fingerprint() {
  let username = '';
  try { username = userInfo().username; } catch { /* Restricted extension host. */ }
  return hash(JSON.stringify([hostname(), platform(), arch(), username]));
}

async function postJson(url, body) {
  // Only a configured Pro attempt reaches this path. Avoid redirects and error bodies.
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify(body),
    redirect: 'manual',
    signal: AbortSignal.timeout(10000),
  });
  const statusCode = response.status;
  if (statusCode !== 200 && statusCode !== 201) {
    await response.body?.cancel().catch(() => {});
    return { statusCode };
  }
  if (!response.body) return { statusCode };
  const chunks = [];
  let bytes = 0;
  for await (const chunk of response.body) {
    bytes += chunk.length;
    if (bytes > 64 * 1024) return { statusCode };
    chunks.push(Buffer.from(chunk));
  }
  try {
    return { statusCode, json: JSON.parse(Buffer.concat(chunks).toString('utf8')) };
  } catch {
    return { statusCode };
  }
}

function active(state, now) {
  return state?.valid === true && state.tier === 'pro' && ['granted', 'offline_grace'].includes(state.status) &&
    [now, state.validatedAt, state.graceUntil].every(Number.isFinite) &&
    now >= state.validatedAt && now < state.graceUntil &&
    (state.expiresAt === null || Number.isFinite(state.expiresAt) && now < state.expiresAt);
}

function checkFeatureAccess(feature, state, now = Date.now()) {
  if (FREE_FEATURES.includes(feature)) return { allowed: true, tier: 'free' };
  if (PRO_FEATURES.includes(feature) && active(state, now)) return { allowed: true, tier: 'pro' };
  return { allowed: false, tier: 'free' };
}

class PolarLicenseClient {
  constructor({
    organizationId = DEFAULT_ORGANIZATION_ID, benefitId = DEFAULT_BENEFIT_ID, storage = memoryStorage(),
    machineFingerprint = fingerprint(), cacheSecret = randomBytes(32), nowFn = Date.now, post = postJson,
  } = {}) {
    this.organizationId = String(organizationId ?? '').trim().toLowerCase();
    this.benefitId = String(benefitId ?? '').trim().toLowerCase();
    this.storage = storage;
    this.machineFingerprint = machineFingerprint;
    this.cacheSecret = cacheSecret;
    this.nowFn = nowFn;
    this.post = post;
    this.cacheBlocked = false;
  }

  configured() {
    return UUID.test(this.organizationId) && UUID.test(this.benefitId);
  }

  mac(record) {
    return createHmac('sha256', this.cacheSecret).update(JSON.stringify([
      'kubeguard-polar-cache-v2', record.version, record.keyHash, record.organizationId, record.benefitId,
      record.machineFingerprint, record.validatedAt, record.graceUntil, record.expiresAt,
    ])).digest('hex');
  }

  async clear() {
    this.cacheBlocked = true;
    try { await this.storage.clear(); } catch { /* Deny reads for this client. */ }
  }

  async getCachedState(key) {
    if (!this.configured()) return refuse('misconfigured');
    if (this.cacheBlocked || typeof key !== 'string' || !key.trim()) return refuse('unlicensed');
    try {
      const record = await this.storage.read();
      if (this.cacheBlocked || record?.version !== 2 || record.keyHash !== hash(key.trim()) ||
        record.organizationId !== this.organizationId || record.benefitId !== this.benefitId ||
        record.machineFingerprint !== this.machineFingerprint || !/^[\da-f]{64}$/.test(record.hmac ?? '') ||
        !timingSafeEqual(Buffer.from(record.hmac, 'hex'), Buffer.from(this.mac(record), 'hex'))) {
        return refuse('unlicensed');
      }
      const state = this.state(record, 'offline_grace');
      return active(state, this.nowFn()) ? state : refuse('cache_expired');
    } catch {
      return refuse('unlicensed');
    }
  }

  state(record, status) {
    const { validatedAt, graceUntil, expiresAt } = record;
    return { valid: true, tier: 'pro', status, validatedAt, graceUntil, expiresAt };
  }

  async validate(key) {
    if (!this.configured()) return refuse('misconfigured');
    if (typeof key !== 'string' || key.trim().length < 6 || key.length > 4096) return refuse('invalid');
    const trimmed = key.trim();
    let response;
    try {
      response = await this.post(VALIDATE_URL, {
        key: trimmed, organization_id: this.organizationId, benefit_id: this.benefitId,
      });
    } catch {
      return this.offline(trimmed);
    }

    const code = response?.statusCode;
    if (code === 429 || Number.isInteger(code) && code >= 500 && code <= 599) return this.offline(trimmed);
    const grant = response?.json;
    const now = this.nowFn();
    const expiry = grant?.expires_at;
    const expiresAt = expiry === null ? null : typeof expiry === 'string' && expiry.trim() ?
      Date.parse(expiry) : NaN;
    if (![200, 201].includes(code) || grant?.status !== 'granted' ||
      grant.disabled !== false && grant.disabled !== undefined ||
      String(grant.organization_id ?? '').toLowerCase() !== this.organizationId ||
      String(grant.benefit_id ?? '').toLowerCase() !== this.benefitId ||
      !Number.isFinite(now) || expiresAt !== null && (!Number.isFinite(expiresAt) || expiresAt <= now)) {
      await this.clear();
      return refuse('denied');
    }
    const record = {
      version: 2, keyHash: hash(trimmed), organizationId: this.organizationId, benefitId: this.benefitId,
      machineFingerprint: this.machineFingerprint, validatedAt: now, graceUntil: now + OFFLINE_GRACE_MS, expiresAt,
    };
    record.hmac = this.mac(record);
    try {
      await this.storage.write(record);
      this.cacheBlocked = false;
    } catch {
      this.cacheBlocked = true;
    }
    return this.state(record, 'granted');
  }

  async offline(key) {
    const cached = await this.getCachedState(key);
    return cached.valid ? cached : refuse('network_error');
  }

  async ensureFresh(key) {
    const cached = await this.getCachedState(key);
    if (cached.valid && this.nowFn() - cached.validatedAt < DAY) return cached;
    return this.validate(key);
  }
}

module.exports = {
  DEFAULT_ORGANIZATION_ID, DEFAULT_BENEFIT_ID, DEFAULT_CHECKOUT_URL, VALIDATE_URL, OFFLINE_GRACE_MS,
  FREE_FEATURES, PRO_FEATURES, PolarLicenseClient, checkFeatureAccess, memoryStorage,
};
