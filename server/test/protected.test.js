/*
 * protected.test.js
 * Tests for JWT authentication middleware and GET /api/protected-resource (Issue #8).
 * Run with: npm test   (from the server folder)
 */

const { test, describe, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const jwt = require('jsonwebtoken');
const { privateKeyToAccount, generatePrivateKey } = require('viem/accounts');
const { createChallengeRouter } = require('../src/challenge');
const { createVerifyRouter, buildChallengeMessage } = require('../src/verify');
const { createAuthMiddleware } = require('../src/authMiddleware');
const { createProtectedRouter } = require('../src/protected');

const DOMAIN = 'auth-server';
const SECRET = 'test-secret';
const DID = 'did:zero:0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a';
const SIGNER = '0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a';

// Helper to sign test JWTs with defaults matching verify.js.
function signToken(payload = { sub: DID, signer: SIGNER }, options = {}, secret = SECRET) {
  return jwt.sign(payload, secret, {
    algorithm: 'HS256',
    expiresIn: 900,
    issuer: DOMAIN,
    audience: DOMAIN,
    jwtid: 'test-jti-1',
    ...options,
  });
}

describe('createAuthMiddleware', () => {
  let server;
  let baseUrl;

  // Spin up a minimal Express app exposing /probe behind createAuthMiddleware.
  beforeEach(async () => {
    const app = express();
    const authMiddleware = createAuthMiddleware({ jwtSecret: SECRET, domain: DOMAIN });
    app.get('/probe', authMiddleware, (req, res) => {
      res.status(200).json({ auth: req.auth });
    });

    await new Promise((resolve) => {
      server = app.listen(0, resolve);
    });
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  // Shut down the ephemeral test server after each test case.
  afterEach(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  // Issue a GET /probe request and return status alongside parsed JSON.
  async function getProbe(headers = {}) {
    const res = await fetch(`${baseUrl}/probe`, { headers });
    return { status: res.status, body: await res.json() };
  }

  test('allows a valid Bearer JWT and attaches req.auth with did, signer, and jti', async () => {
    const token = signToken();
    const { status, body } = await getProbe({ Authorization: `Bearer ${token}` });

    assert.equal(status, 200);
    assert.deepEqual(body.auth, {
      did: DID,
      signer: SIGNER,
      jti: 'test-jti-1',
    });
  });

  test('accepts case-insensitive Bearer scheme', async () => {
    const token = signToken();
    const { status, body } = await getProbe({ Authorization: `bearer ${token}` });

    assert.equal(status, 200);
    assert.equal(body.auth.did, DID);
  });

  test('rejects missing Authorization header with 401', async () => {
    const { status, body } = await getProbe();
    assert.equal(status, 401);
    assert.deepEqual(body, { error: 'Unauthorized.' });
  });

  test('rejects malformed Authorization headers with 401', async () => {
    const token = signToken();
    const malformed = [
      `Basic ${token}`,
      'Bearer',
      'Bearer   ',
      `Bearer ${token} extra`,
      token,
    ];

    for (const header of malformed) {
      const { status, body } = await getProbe({ Authorization: header });
      assert.equal(status, 401, `expected 401 for header: ${header}`);
      assert.deepEqual(body, { error: 'Unauthorized.' });
    }
  });

  test('rejects a tampered JWT signature with 401', async () => {
    const token = signToken();
    const parts = token.split('.');
    const sig = parts[2];
    const flipped = sig[0] === 'a' ? 'b' : 'a';
    const tampered = `${parts[0]}.${parts[1]}.${flipped}${sig.slice(1)}`;

    const { status, body } = await getProbe({ Authorization: `Bearer ${tampered}` });
    assert.equal(status, 401);
    assert.deepEqual(body, { error: 'Unauthorized.' });
  });

  test('rejects a JWT signed with a different secret with 401', async () => {
    const token = signToken(undefined, undefined, 'wrong-secret');
    const { status, body } = await getProbe({ Authorization: `Bearer ${token}` });

    assert.equal(status, 401);
    assert.deepEqual(body, { error: 'Unauthorized.' });
  });

  test('rejects an expired JWT with 401', async () => {
    const token = signToken({ sub: DID, signer: SIGNER }, { expiresIn: -10 });
    const { status, body } = await getProbe({ Authorization: `Bearer ${token}` });

    assert.equal(status, 401);
    assert.deepEqual(body, { error: 'Unauthorized.' });
  });

  test('rejects unsigned (alg: none) JWT with 401', async () => {
    const header = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const payload = Buffer.from(
      JSON.stringify({
        sub: DID,
        iss: DOMAIN,
        aud: DOMAIN,
        exp: Math.floor(Date.now() / 1000) + 900,
      })
    ).toString('base64url');
    const unsignedToken = `${header}.${payload}.`;

    const { status, body } = await getProbe({ Authorization: `Bearer ${unsignedToken}` });
    assert.equal(status, 401);
    assert.deepEqual(body, { error: 'Unauthorized.' });
  });

  test('rejects JWT with wrong issuer or audience with 401', async () => {
    const wrongIss = signToken(undefined, { issuer: 'other-server' });
    const wrongAud = signToken(undefined, { audience: 'other-audience' });

    for (const token of [wrongIss, wrongAud]) {
      const { status, body } = await getProbe({ Authorization: `Bearer ${token}` });
      assert.equal(status, 401);
      assert.deepEqual(body, { error: 'Unauthorized.' });
    }
  });

  test('rejects JWT missing sub or containing an invalid DID format with 401', async () => {
    const missingSub = signToken({ signer: SIGNER });
    const badDid = signToken({ sub: 'not-a-did', signer: SIGNER });

    for (const token of [missingSub, badDid]) {
      const { status, body } = await getProbe({ Authorization: `Bearer ${token}` });
      assert.equal(status, 401);
      assert.deepEqual(body, { error: 'Unauthorized.' });
    }
  });

  test('returns identical generic error body across failure modes', async () => {
    const missing = await getProbe();
    const expired = await getProbe({
      Authorization: `Bearer ${signToken({ sub: DID }, { expiresIn: -5 })}`,
    });
    const wrongSecret = await getProbe({
      Authorization: `Bearer ${signToken(undefined, undefined, 'other')}`,
    });

    assert.deepEqual(missing.body, expired.body);
    assert.deepEqual(expired.body, wrongSecret.body);
  });
});

// Minimal in-memory Redis stub supporting single-use challenge nonces.
class FakeRedis {
  constructor() {
    this.store = new Map();
    this.isReady = true;
  }
  async set(key, value, opts = {}) {
    if (opts.NX && this.store.has(key)) return null;
    this.store.set(key, { value });
    return 'OK';
  }
  async getDel(key) {
    const entry = this.store.get(key);
    if (!entry) return null;
    this.store.delete(key);
    return entry.value;
  }
}

// Minimal IdentityRegistry stub mapping DIDs to active signer addresses.
class FakeRegistry {
  constructor() {
    this.ids = new Map();
  }
  register(did, signer) {
    this.ids.set(did, { signer, active: true });
  }
  async isAuthorizedSigner(did, candidate) {
    const idt = this.ids.get(did);
    return !!idt && idt.active && idt.signer.toLowerCase() === candidate.toLowerCase();
  }
}

describe('GET /api/protected-resource', () => {
  let server;
  let baseUrl;
  let alice;

  // Wire /auth/challenge, /auth/verify, and /api/protected-resource together with fakes.
  beforeEach(async () => {
    const redis = new FakeRedis();
    const registry = new FakeRegistry();
    alice = privateKeyToAccount(generatePrivateKey());
    registry.register(DID, alice.address);

    const app = express();
    app.use(express.json());
    app.use('/auth', createChallengeRouter(redis, { domain: DOMAIN }));
    app.use('/auth', createVerifyRouter({
      redisClient: redis,
      getRegistry: () => registry,
      domain: DOMAIN,
      jwtSecret: SECRET,
    }));
    const authMiddleware = createAuthMiddleware({ jwtSecret: SECRET, domain: DOMAIN });
    app.use('/api', createProtectedRouter({ authMiddleware }));

    await new Promise((resolve) => {
      server = app.listen(0, resolve);
    });
    baseUrl = `http://127.0.0.1:${server.address().port}`;
  });

  afterEach(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  test('rejects unauthenticated requests with 401', async () => {
    const res = await fetch(`${baseUrl}/api/protected-resource`);
    assert.equal(res.status, 401);
    assert.deepEqual(await res.json(), { error: 'Unauthorized.' });
  });

  test('rejects tampered tokens with 401', async () => {
    const token = signToken();
    const parts = token.split('.');
    const tampered = `${parts[0]}.${parts[1]}.tamperedSignature`;

    const res = await fetch(`${baseUrl}/api/protected-resource`, {
      headers: { Authorization: `Bearer ${tampered}` },
    });
    assert.equal(res.status, 401);
    assert.deepEqual(await res.json(), { error: 'Unauthorized.' });
  });

  test('rejects expired tokens with 401', async () => {
    const expiredToken = signToken({ sub: DID, signer: alice.address }, { expiresIn: -1 });
    const res = await fetch(`${baseUrl}/api/protected-resource`, {
      headers: { Authorization: `Bearer ${expiredToken}` },
    });
    assert.equal(res.status, 401);
    assert.deepEqual(await res.json(), { error: 'Unauthorized.' });
  });

  test('returns sample protected data and authenticated did claim after full login flow', async () => {
    // 1. Request challenge
    const chRes = await fetch(`${baseUrl}/auth/challenge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ did: DID }),
    });
    assert.equal(chRes.status, 200);
    const ch = await chRes.json();

    // 2. Sign challenge and verify to obtain JWT
    const message = buildChallengeMessage({
      did: DID,
      domain: ch.domain,
      nonce: ch.nonce,
      issuedAt: ch.issuedAt,
    });
    const signature = await alice.signMessage({ message });
    const verifyRes = await fetch(`${baseUrl}/auth/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ did: DID, nonce: ch.nonce, signature }),
    });
    assert.equal(verifyRes.status, 200);
    const { token } = await verifyRes.json();

    // 3. Access protected resource with Bearer JWT
    const res = await fetch(`${baseUrl}/api/protected-resource`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.did, DID);
    assert.equal(body.signer, alice.address);
    assert.equal(typeof body.message, 'string');
    assert.ok(body.data && typeof body.data === 'object');
    assert.equal(Number.isNaN(Date.parse(body.timestamp)), false);
  });
});
