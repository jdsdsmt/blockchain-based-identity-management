/*
 * verify.test.js
 * Tests for POST /auth/verify (Issue #7), run through the full login flow:
 * request a challenge -> sign it with a real secp256k1 key -> verify.
 *
 * Uses a fake Redis (same idea as challenge.test.js) and a fake registry
 * standing in for the IdentityRegistry contract, so no blockchain is needed.
 * Run with: npm test   (from the server folder)
 */

const { test, describe, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const jwt = require('jsonwebtoken');
const { privateKeyToAccount, generatePrivateKey } = require('viem/accounts');
const { createChallengeRouter } = require('../src/challenge');
const { createVerifyRouter, buildChallengeMessage } = require('../src/verify');

const DOMAIN = 'auth-server';
const SECRET = 'test-secret';
const DID = 'did:zero:alice';

//fake Redis: a Map with expiry times and a clock we can move forward
class FakeRedis {
  constructor() {
    this.store = new Map();
    this.now = 0;
    this.isReady = true;
  }
  advance(seconds) {
    this.now += seconds * 1000;
  }
  _alive(key) {
    const entry = this.store.get(key);
    if (!entry) return null;
    if (entry.expiresAt !== null && this.now >= entry.expiresAt) {
      this.store.delete(key);
      return null;
    }
    return entry;
  }
  async set(key, value, opts = {}) {
    if (opts.NX && this._alive(key)) return null;
    this.store.set(key, { value, expiresAt: opts.EX ? this.now + opts.EX * 1000 : null });
    return 'OK';
  }
  async getDel(key) {
    const entry = this._alive(key);
    if (!entry) return null;
    this.store.delete(key);
    return entry.value;
  }
}

//fake IdentityRegistry: same rule as the real isAuthorizedSigner
class FakeRegistry {
  constructor() {
    this.ids = new Map(); // did -> { signer, active }
    this.fail = false; // simulate the blockchain being unreachable
  }
  register(did, signer) {
    this.ids.set(did, { signer, active: true });
  }
  async isAuthorizedSigner(did, candidate) {
    if (this.fail) throw new Error('RPC down');
    const idt = this.ids.get(did);
    return !!idt && idt.active && idt.signer.toLowerCase() === candidate.toLowerCase();
  }
}

let redis;
let registry;
let registryAvailable;
let server;
let baseUrl;
let alice; // alice's wallet (a real secp256k1 key)

beforeEach(async () => {
  redis = new FakeRedis();
  registry = new FakeRegistry();
  registryAvailable = true;
  alice = privateKeyToAccount(generatePrivateKey());
  registry.register(DID, alice.address);

  //same wiring as index.js, with fakes swapped in
  const app = express();
  app.use(express.json());
  app.use('/auth', createChallengeRouter(redis, { domain: DOMAIN }));
  app.use('/auth', createVerifyRouter({
    redisClient: redis,
    getRegistry: () => (registryAvailable ? registry : null),
    domain: DOMAIN,
    jwtSecret: SECRET,
  }));
  await new Promise((resolve) => {
    server = app.listen(0, resolve);
  });
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

afterEach(async () => {
  await new Promise((resolve) => server.close(resolve));
});

async function post(route, body) {
  const res = await fetch(`${baseUrl}${route}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { status: res.status, body: await res.json() };
}

//does what the client wallet does: get a challenge and sign it
async function getSignedChallenge(account, did = DID, overrides = {}) {
  const { body: ch } = await post('/auth/challenge', { did });
  const message = buildChallengeMessage({
    did,
    domain: overrides.domain || ch.domain,
    nonce: ch.nonce,
    issuedAt: ch.issuedAt,
  });
  const signature = await account.signMessage({ message });
  return { did, nonce: ch.nonce, signature };
}

describe('POST /auth/verify - successful login', () => {
  test('a correctly signed challenge returns a valid JWT', async () => {
    const proof = await getSignedChallenge(alice);
    const { status, body } = await post('/auth/verify', proof);

    assert.equal(status, 200);
    assert.equal(body.expiresIn, 900);
    const claims = jwt.verify(body.token, SECRET, { issuer: DOMAIN, audience: DOMAIN });
    assert.equal(claims.sub, DID);
    assert.equal(claims.signer, alice.address);
    assert.ok(claims.exp - claims.iat === 900, 'token should last 15 minutes');
  });
});

describe('POST /auth/verify - replay and expiry', () => {
  test('replaying the same proof is rejected', async () => {
    const proof = await getSignedChallenge(alice);
    assert.equal((await post('/auth/verify', proof)).status, 200);
    const replay = await post('/auth/verify', proof);
    assert.equal(replay.status, 401);
  });

  test('a proof for an expired nonce is rejected', async () => {
    const proof = await getSignedChallenge(alice);
    redis.advance(61);
    assert.equal((await post('/auth/verify', proof)).status, 401);
  });

  test('a made-up nonce is rejected', async () => {
    const proof = await getSignedChallenge(alice);
    proof.nonce = 'ab'.repeat(32);
    assert.equal((await post('/auth/verify', proof)).status, 401);
  });

  test('a nonce issued to another DID cannot be used', async () => {
    const bob = privateKeyToAccount(generatePrivateKey());
    registry.register('did:zero:bob', bob.address);
    const { body: ch } = await post('/auth/challenge', { did: 'did:zero:bob' });
    //alice tries to use bob's nonce
    const message = buildChallengeMessage({ did: DID, domain: DOMAIN, nonce: ch.nonce, issuedAt: ch.issuedAt });
    const signature = await alice.signMessage({ message });
    assert.equal((await post('/auth/verify', { did: DID, nonce: ch.nonce, signature })).status, 401);
  });
});

describe('POST /auth/verify - bad signatures', () => {
  test('a signature from the wrong key is rejected', async () => {
    const mallory = privateKeyToAccount(generatePrivateKey());
    const proof = await getSignedChallenge(mallory);
    assert.equal((await post('/auth/verify', proof)).status, 401);
  });

  test('a failed attempt burns the nonce (no retries)', async () => {
    const { body: ch } = await post('/auth/challenge', { did: DID });
    const mallory = privateKeyToAccount(generatePrivateKey());
    const msg = buildChallengeMessage({ did: DID, domain: DOMAIN, nonce: ch.nonce, issuedAt: ch.issuedAt });
    const bad = await mallory.signMessage({ message: msg });
    assert.equal((await post('/auth/verify', { did: DID, nonce: ch.nonce, signature: bad })).status, 401);
    //now even alice's correct signature for that nonce fails, it was burned
    const good = await alice.signMessage({ message: msg });
    assert.equal((await post('/auth/verify', { did: DID, nonce: ch.nonce, signature: good })).status, 401);
  });

  test('a signature for a different domain is rejected (MITM / phishing relay)', async () => {
    const proof = await getSignedChallenge(alice, DID, { domain: 'evil-site.com' });
    assert.equal((await post('/auth/verify', proof)).status, 401);
  });

  test('a tampered signature is rejected', async () => {
    const proof = await getSignedChallenge(alice);
    //flip one hex character in the middle of the signature
    const i = 40;
    const flipped = proof.signature[i] === 'a' ? 'b' : 'a';
    proof.signature = proof.signature.slice(0, i) + flipped + proof.signature.slice(i + 1);
    assert.equal((await post('/auth/verify', proof)).status, 401);
  });

  test('malformed requests are rejected', async () => {
    const proof = await getSignedChallenge(alice);
    const bads = [
      {},
      { ...proof, did: undefined },
      { ...proof, did: 'not-a-did' },
      { ...proof, nonce: undefined },
      { ...proof, signature: undefined },
      { ...proof, signature: '0x1234' },
      { ...proof, signature: 'z'.repeat(132) },
    ];
    for (const bad of bads) {
      assert.equal((await post('/auth/verify', bad)).status, 401, JSON.stringify(bad));
    }
  });

  test('error responses do not reveal which check failed', async () => {
    const mallory = privateKeyToAccount(generatePrivateKey());
    const wrongKey = await post('/auth/verify', await getSignedChallenge(mallory));
    const proof = await getSignedChallenge(alice);
    proof.nonce = 'cd'.repeat(32);
    const badNonce = await post('/auth/verify', proof);
    assert.deepEqual(wrongKey.body, badNonce.body);
  });
});

describe('POST /auth/verify - on-chain registry checks', () => {
  test('an unregistered DID is rejected', async () => {
    const proof = await getSignedChallenge(alice, 'did:zero:nobody');
    assert.equal((await post('/auth/verify', proof)).status, 401);
  });

  test('a revoked DID is rejected', async () => {
    registry.ids.get(DID).active = false;
    const proof = await getSignedChallenge(alice);
    assert.equal((await post('/auth/verify', proof)).status, 401);
  });

  test('after key rotation the old key is rejected and the new key works', async () => {
    const newKey = privateKeyToAccount(generatePrivateKey());
    registry.ids.get(DID).signer = newKey.address;
    assert.equal((await post('/auth/verify', await getSignedChallenge(alice))).status, 401);
    assert.equal((await post('/auth/verify', await getSignedChallenge(newKey))).status, 200);
  });
});

describe('POST /auth/verify - service availability', () => {
  test('returns 503 if the blockchain lookup fails', async () => {
    const proof = await getSignedChallenge(alice);
    registry.fail = true;
    assert.equal((await post('/auth/verify', proof)).status, 503);
  });

  test('returns 503 if the contract is not deployed yet', async () => {
    const proof = await getSignedChallenge(alice);
    registryAvailable = false;
    assert.equal((await post('/auth/verify', proof)).status, 503);
  });

  test('returns 503 if Redis is down', async () => {
    const proof = await getSignedChallenge(alice);
    redis.isReady = false;
    assert.equal((await post('/auth/verify', proof)).status, 503);
  });
});

describe('buildChallengeMessage', () => {
  test('matches the client format in client/src/auth.ts exactly', () => {
    const msg = buildChallengeMessage({
      did: 'did:zero:alice',
      domain: 'auth-server',
      nonce: 'ab'.repeat(32),
      issuedAt: '2026-12-03T17:00:00.000Z',
    });
    assert.equal(
      msg,
      'DID Authentication Challenge\n' +
        'DID: did:zero:alice\n' +
        'Domain: auth-server\n' +
        `Nonce: ${'ab'.repeat(32)}\n` +
        'Issued At: 2026-12-03T17:00:00.000Z'
    );
  });
});


