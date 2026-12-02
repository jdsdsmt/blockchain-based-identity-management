/*
 * challenge.test.js
 * Tests for POST /auth/challenge and consumeChallenge (Issue #5).
 * Uses Node's built-in test runner, so no extra packages are needed.
 * Run with: npm test   (from the server folder)
 *
 * Instead of a real Redis server, these tests use a small fake Redis that
 * supports the same calls (set with EX/NX, getDel) and has a controllable
 * clock, so we can test expiry without actually waiting 60 seconds.
 */

const { test, describe, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const {
  createChallengeRouter,
  consumeChallenge,
  isValidDid,
} = require('../src/challenge');

//fake Redis: a Map with expiry times and a clock we can move forward
class FakeRedis {
  constructor() {
    this.store = new Map();
    this.now = 0; // fake time in ms
    this.isReady = true;
    this.lastSetOptions = null;
  }
  advance(seconds) {
    this.now += seconds * 1000;
  }
  _alive(key) {
    const entry = this.store.get(key);
    if (!entry) return null;
    if (entry.expiresAt !== null && this.now >= entry.expiresAt) {
      this.store.delete(key); // expired, Redis would have removed it
      return null;
    }
    return entry;
  }
  async set(key, value, opts = {}) {
    this.lastSetOptions = opts;
    if (opts.NX && this._alive(key)) return null;
    const expiresAt = opts.EX ? this.now + opts.EX * 1000 : null;
    this.store.set(key, { value, expiresAt });
    return 'OK';
  }
  async getDel(key) {
    const entry = this._alive(key);
    if (!entry) return null;
    this.store.delete(key);
    return entry.value;
  }
}

const DID = 'did:zero:alice';

let redis;
let server;
let baseUrl;

//start a small Express app with only the challenge router on a random port
beforeEach(async () => {
  redis = new FakeRedis();
  const app = express();
  app.use(express.json());
  app.use('/auth', createChallengeRouter(redis, { domain: 'auth-server' }));
  await new Promise((resolve) => {
    server = app.listen(0, resolve);
  });
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

afterEach(async () => {
  await new Promise((resolve) => server.close(resolve));
});

//helper: POST /auth/challenge with a JSON body
async function requestChallenge(body) {
  const res = await fetch(`${baseUrl}/auth/challenge`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  return { status: res.status, body: await res.json() };
}

describe('POST /auth/challenge', () => {
  test('returns a 32-byte hex nonce with a 60 second expiry', async () => {
    const { status, body } = await requestChallenge({ did: DID });
    assert.equal(status, 200);
    assert.match(body.nonce, /^[0-9a-f]{64}$/);
    assert.equal(body.expiresIn, 60);
    assert.equal(body.domain, 'auth-server');
    assert.ok(!Number.isNaN(Date.parse(body.issuedAt)));
  });

  test('stores the nonce in Redis mapped to the DID with EX and NX', async () => {
    const { body } = await requestChallenge({ did: DID });
    const entry = redis.store.get(`challenge:${body.nonce}`);
    assert.ok(entry, 'nonce should be stored in Redis');
    assert.equal(JSON.parse(entry.value).did, DID);
    assert.equal(redis.lastSetOptions.EX, 60);
    assert.equal(redis.lastSetOptions.NX, true);
  });

  test('every request gets a different nonce', async () => {
    const nonces = new Set();
    for (let i = 0; i < 50; i++) {
      const { body } = await requestChallenge({ did: DID });
      nonces.add(body.nonce);
    }
    assert.equal(nonces.size, 50);
  });

  test('rejects a missing DID', async () => {
    const { status } = await requestChallenge({});
    assert.equal(status, 400);
  });

  test('rejects malformed DIDs', async () => {
    for (const bad of ['', 'alice', 'did:', 'did:zero:', 123, null, 'did:zero:' + 'a'.repeat(300)]) {
      const { status } = await requestChallenge({ did: bad });
      assert.equal(status, 400, `expected 400 for ${JSON.stringify(bad)}`);
    }
    assert.equal(redis.store.size, 0, 'nothing should be stored for bad input');
  });

  test('returns 503 when Redis is unavailable', async () => {
    redis.isReady = false;
    const { status } = await requestChallenge({ did: DID });
    assert.equal(status, 503);
  });
});

describe('consumeChallenge (replay protection)', () => {
  test('a fresh nonce is accepted once for the right DID', async () => {
    const { body } = await requestChallenge({ did: DID });
    const result = await consumeChallenge(redis, body.nonce, DID);
    assert.equal(result.ok, true);
  });

  test('replaying the same nonce is rejected', async () => {
    const { body } = await requestChallenge({ did: DID });
    await consumeChallenge(redis, body.nonce, DID);
    const replay = await consumeChallenge(redis, body.nonce, DID);
    assert.deepEqual(replay, { ok: false, reason: 'expired_or_used' });
  });

  test('an expired nonce is rejected', async () => {
    const { body } = await requestChallenge({ did: DID });
    redis.advance(61); // move the fake clock past the 60s TTL
    const result = await consumeChallenge(redis, body.nonce, DID);
    assert.deepEqual(result, { ok: false, reason: 'expired_or_used' });
  });

  test('a nonce is still valid just before it expires', async () => {
    const { body } = await requestChallenge({ did: DID });
    redis.advance(59);
    const result = await consumeChallenge(redis, body.nonce, DID);
    assert.equal(result.ok, true);
  });

  test('a nonce issued to one DID cannot be used by another, and is burned', async () => {
    const { body } = await requestChallenge({ did: DID });
    const wrong = await consumeChallenge(redis, body.nonce, 'did:zero:mallory');
    assert.deepEqual(wrong, { ok: false, reason: 'did_mismatch' });
    //the attempt burned it, so the real owner can't reuse it either
    const after = await consumeChallenge(redis, body.nonce, DID);
    assert.equal(after.ok, false);
  });

  test('a made-up nonce is rejected', async () => {
    const fake = 'ab'.repeat(32);
    const result = await consumeChallenge(redis, fake, DID);
    assert.deepEqual(result, { ok: false, reason: 'expired_or_used' });
  });

  test('a badly formatted nonce is rejected without hitting Redis', async () => {
    for (const bad of ['', 'xyz', 'AB'.repeat(32), 42, null]) {
      const result = await consumeChallenge(redis, bad, DID);
      assert.deepEqual(result, { ok: false, reason: 'invalid_nonce' });
    }
  });
});

describe('isValidDid', () => {
  test('accepts normal DIDs', () => {
    assert.ok(isValidDid('did:zero:alice'));
    assert.ok(isValidDid('did:ethr:0xAbC123'));
  });
});


