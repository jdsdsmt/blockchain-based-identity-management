// Unit tests for canonical challenge formatting, deterministic EIP-191 signing,
// and /auth/challenge + /auth/verify HTTP client interactions.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { type Address, type Hex, recoverMessageAddress } from 'viem';

import {
  authenticateWallet,
  buildChallengeMessage,
  fetchProtectedResource,
  requestChallenge,
  signChallenge,
  submitChallengeProof,
} from '../src/auth';

const SAMPLE_PRIVATE_KEY = ('0x' + '11'.repeat(32)) as Hex;
const SAMPLE_ADDRESS = '0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a' as Address;
const SAMPLE_DID = `did:zero:${SAMPLE_ADDRESS}`;
const SAMPLE_NONCE = 'ab'.repeat(32);
const SAMPLE_DOMAIN = 'auth-server';
const SAMPLE_ISSUED_AT = '2026-12-02T20:00:00.000Z';

// Build a mock Fetch Response object with a JSON body and HTTP status.
function makeJsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('auth module', () => {
  describe('buildChallengeMessage', () => {
    it('builds a deterministic canonical message containing did, domain, nonce, and issuedAt', () => {
      // Build the canonical message twice and confirm identical output and bound fields.
      const input = {
        did: SAMPLE_DID,
        nonce: SAMPLE_NONCE,
        domain: SAMPLE_DOMAIN,
        issuedAt: SAMPLE_ISSUED_AT,
      };

      const msg1 = buildChallengeMessage(input);
      const msg2 = buildChallengeMessage({ ...input });

      assert.equal(msg1, msg2);
      assert.match(msg1, new RegExp(`DID: ${SAMPLE_DID}`));
      assert.match(msg1, new RegExp(`Domain: ${SAMPLE_DOMAIN}`));
      assert.match(msg1, new RegExp(`Nonce: ${SAMPLE_NONCE}`));
      assert.match(msg1, new RegExp(`Issued At: ${SAMPLE_ISSUED_AT}`));
    });

    it('rejects missing or empty challenge fields', () => {
      // Verify each required challenge field is enforced before signing.
      assert.throws(
        () =>
          buildChallengeMessage({
            did: '',
            nonce: SAMPLE_NONCE,
            domain: SAMPLE_DOMAIN,
            issuedAt: SAMPLE_ISSUED_AT,
          }),
        /did/i
      );
      assert.throws(
        () =>
          buildChallengeMessage({
            did: SAMPLE_DID,
            nonce: '',
            domain: SAMPLE_DOMAIN,
            issuedAt: SAMPLE_ISSUED_AT,
          }),
        /nonce/i
      );
      assert.throws(
        () =>
          buildChallengeMessage({
            did: SAMPLE_DID,
            nonce: SAMPLE_NONCE,
            domain: '',
            issuedAt: SAMPLE_ISSUED_AT,
          }),
        /domain/i
      );
      assert.throws(
        () =>
          buildChallengeMessage({
            did: SAMPLE_DID,
            nonce: SAMPLE_NONCE,
            domain: SAMPLE_DOMAIN,
            issuedAt: '',
          }),
        /issuedAt/i
      );
    });
  });

  describe('signChallenge', () => {
    it('signs deterministically with EIP-191 and recovers back to the wallet address', async () => {
      // Sign the same challenge twice to verify RFC 6979 determinism.
      const challenge = {
        did: SAMPLE_DID,
        nonce: SAMPLE_NONCE,
        domain: SAMPLE_DOMAIN,
        issuedAt: SAMPLE_ISSUED_AT,
      };

      const sig1 = await signChallenge({ privateKey: SAMPLE_PRIVATE_KEY, challenge });
      const sig2 = await signChallenge({ privateKey: SAMPLE_PRIVATE_KEY, challenge });

      assert.match(sig1, /^0x[0-9a-f]{130}$/i);
      assert.equal(sig1, sig2);

      // Recover the signer address using viem and confirm it matches the wallet address.
      const message = buildChallengeMessage(challenge);
      const recovered = await recoverMessageAddress({ message, signature: sig1 });
      assert.equal(recovered.toLowerCase(), SAMPLE_ADDRESS);
    });

    it('produces a different signature if nonce, domain, issuedAt, or did changes', async () => {
      // Mutate each field individually and verify the signature changes every time.
      const base = {
        did: SAMPLE_DID,
        nonce: SAMPLE_NONCE,
        domain: SAMPLE_DOMAIN,
        issuedAt: SAMPLE_ISSUED_AT,
      };
      const baseSig = await signChallenge({ privateKey: SAMPLE_PRIVATE_KEY, challenge: base });

      const diffNonce = await signChallenge({
        privateKey: SAMPLE_PRIVATE_KEY,
        challenge: { ...base, nonce: 'cd'.repeat(32) },
      });
      const diffDomain = await signChallenge({
        privateKey: SAMPLE_PRIVATE_KEY,
        challenge: { ...base, domain: 'evil.example' },
      });
      const diffIssuedAt = await signChallenge({
        privateKey: SAMPLE_PRIVATE_KEY,
        challenge: { ...base, issuedAt: '2026-12-02T20:01:00.000Z' },
      });
      const diffDid = await signChallenge({
        privateKey: SAMPLE_PRIVATE_KEY,
        challenge: { ...base, did: 'did:zero:0x0000000000000000000000000000000000000001' },
      });

      assert.notEqual(diffNonce, baseSig);
      assert.notEqual(diffDomain, baseSig);
      assert.notEqual(diffIssuedAt, baseSig);
      assert.notEqual(diffDid, baseSig);
    });
  });

  describe('requestChallenge', () => {
    it('POSTs { did } to /auth/challenge and returns parsed challenge metadata', async () => {
      // Capture outbound request parameters with a mocked fetch function.
      const calls: Array<{ url: string; init?: RequestInit }> = [];
      const mockFetch = async (url: string | URL | Request, init?: RequestInit) => {
        calls.push({ url: String(url), init });
        return makeJsonResponse(200, {
          nonce: SAMPLE_NONCE,
          expiresIn: 60,
          domain: SAMPLE_DOMAIN,
          issuedAt: SAMPLE_ISSUED_AT,
        });
      };

      // Request a challenge with a trailing slash in authServerUrl to test normalization.
      const challenge = await requestChallenge({
        authServerUrl: 'http://auth-server:3000/',
        did: SAMPLE_DID,
        fetchFn: mockFetch,
      });

      assert.equal(calls.length, 1);
      assert.equal(calls[0].url, 'http://auth-server:3000/auth/challenge');
      assert.equal(calls[0].init?.method, 'POST');
      assert.deepEqual(JSON.parse(String(calls[0].init?.body)), { did: SAMPLE_DID });
      assert.deepEqual(challenge, {
        nonce: SAMPLE_NONCE,
        expiresIn: 60,
        domain: SAMPLE_DOMAIN,
        issuedAt: SAMPLE_ISSUED_AT,
      });
    });

    it('throws a clear error on non-2xx responses or invalid challenge payloads', async () => {
      // Confirm 503 error messages from the server are surfaced clearly.
      await assert.rejects(
        () =>
          requestChallenge({
            authServerUrl: 'http://auth-server:3000',
            did: SAMPLE_DID,
            fetchFn: async () =>
              makeJsonResponse(503, { error: 'Challenge store unavailable, try again shortly.' }),
          }),
        /503.*Challenge store unavailable/
      );

      // Confirm malformed non-hex nonces are rejected.
      await assert.rejects(
        () =>
          requestChallenge({
            authServerUrl: 'http://auth-server:3000',
            did: SAMPLE_DID,
            fetchFn: async () =>
              makeJsonResponse(200, {
                nonce: 'not-hex',
                expiresIn: 60,
                domain: SAMPLE_DOMAIN,
                issuedAt: SAMPLE_ISSUED_AT,
              }),
          }),
        /nonce/i
      );
    });
  });

  describe('submitChallengeProof', () => {
    it('POSTs { did, nonce, signature } to /auth/verify and returns the JWT', async () => {
      // Capture the /auth/verify request and return a mock session JWT.
      const calls: Array<{ url: string; init?: RequestInit }> = [];
      const sig = ('0x' + 'aa'.repeat(65)) as Hex;
      const mockFetch = async (url: string | URL | Request, init?: RequestInit) => {
        calls.push({ url: String(url), init });
        return makeJsonResponse(200, { token: 'jwt.header.sig', expiresIn: 900 });
      };

      const res = await submitChallengeProof({
        authServerUrl: 'http://auth-server:3000',
        did: SAMPLE_DID,
        nonce: SAMPLE_NONCE,
        signature: sig,
        fetchFn: mockFetch,
      });

      // Verify endpoint, JSON payload, and parsed JWT response.
      assert.equal(calls.length, 1);
      assert.equal(calls[0].url, 'http://auth-server:3000/auth/verify');
      assert.equal(calls[0].init?.method, 'POST');
      assert.deepEqual(JSON.parse(String(calls[0].init?.body)), {
        did: SAMPLE_DID,
        nonce: SAMPLE_NONCE,
        signature: sig,
      });
      assert.deepEqual(res, { token: 'jwt.header.sig', expiresIn: 900 });
    });

    it('rejects 401 Unauthorized and responses missing a token', async () => {
      const sig = ('0x' + 'aa'.repeat(65)) as Hex;

      // Confirm 401 errors surface the server rejection reason.
      await assert.rejects(
        () =>
          submitChallengeProof({
            authServerUrl: 'http://auth-server:3000',
            did: SAMPLE_DID,
            nonce: SAMPLE_NONCE,
            signature: sig,
            fetchFn: async () => makeJsonResponse(401, { error: 'Invalid signature' }),
          }),
        /401.*Invalid signature/
      );

      // Confirm 200 responses without a session token are rejected.
      await assert.rejects(
        () =>
          submitChallengeProof({
            authServerUrl: 'http://auth-server:3000',
            did: SAMPLE_DID,
            nonce: SAMPLE_NONCE,
            signature: sig,
            fetchFn: async () => makeJsonResponse(200, { ok: true }),
          }),
        /token/i
      );
    });
  });

  describe('authenticateWallet', () => {
    it('requests challenge, signs payload deterministically, verifies proof, and returns session details', async () => {
      // Simulate sequential /auth/challenge and /auth/verify endpoints in one fetch stub.
      let verifyBody: Record<string, unknown> | undefined;
      const mockFetch = async (url: string | URL | Request, init?: RequestInit) => {
        if (String(url).endsWith('/auth/challenge')) {
          return makeJsonResponse(200, {
            nonce: SAMPLE_NONCE,
            expiresIn: 60,
            domain: SAMPLE_DOMAIN,
            issuedAt: SAMPLE_ISSUED_AT,
          });
        }
        verifyBody = JSON.parse(String(init?.body));
        return makeJsonResponse(200, { token: 'session.jwt.value', expiresIn: 300 });
      };

      // Run the full authentication flow and verify returned session fields.
      const result = await authenticateWallet({
        authServerUrl: 'http://auth-server:3000',
        did: SAMPLE_DID,
        privateKey: SAMPLE_PRIVATE_KEY,
        fetchFn: mockFetch,
      });

      assert.equal(result.token, 'session.jwt.value');
      assert.equal(result.did, SAMPLE_DID);
      assert.equal(result.nonce, SAMPLE_NONCE);
      assert.equal(result.expiresIn, 300);
      assert.equal(verifyBody?.did, SAMPLE_DID);
      assert.equal(verifyBody?.nonce, SAMPLE_NONCE);

      // Verify the submitted signature recovers to the wallet address over the canonical message.
      const expectedMessage = buildChallengeMessage({
        did: SAMPLE_DID,
        nonce: SAMPLE_NONCE,
        domain: SAMPLE_DOMAIN,
        issuedAt: SAMPLE_ISSUED_AT,
      });
      const recovered = await recoverMessageAddress({
        message: expectedMessage,
        signature: verifyBody?.signature as Hex,
      });
      assert.equal(recovered.toLowerCase(), SAMPLE_ADDRESS);
    });
  });

  describe('fetchProtectedResource', () => {
    it('GETs /api/protected-resource with Bearer token and returns parsed resource payload', async () => {
      // Stub fetch to capture the outgoing GET request and Authorization header.
      const calls: Array<{ url: string; init?: RequestInit }> = [];
      const mockFetch = async (url: string | URL | Request, init?: RequestInit) => {
        calls.push({ url: String(url), init });
        return makeJsonResponse(200, {
          did: SAMPLE_DID,
          resource: 'sample-protected-resource',
          message: 'Access granted to protected DID resource.',
          data: { classification: 'confidential' },
        });
      };

      // Invoke fetchProtectedResource with a trailing slash to verify URL normalization.
      const res = await fetchProtectedResource({
        authServerUrl: 'http://auth-server:3000/',
        token: 'jwt.token.value',
        fetchFn: mockFetch,
      });

      // Verify request method, Bearer header, and returned DID/resource fields.
      assert.equal(calls.length, 1);
      assert.equal(calls[0].url, 'http://auth-server:3000/api/protected-resource');
      assert.equal(calls[0].init?.method, 'GET');
      assert.deepEqual(calls[0].init?.headers, {
        Authorization: 'Bearer jwt.token.value',
      });
      assert.equal(res.did, SAMPLE_DID);
      assert.equal(res.resource, 'sample-protected-resource');
      assert.deepEqual(res.data, { classification: 'confidential' });
    });

    it('rejects empty token or authServerUrl without making a network request', async () => {
      // Ensure client-side validation aborts before invoking fetch.
      let called = false;
      const mockFetch = async () => {
        called = true;
        return makeJsonResponse(200, { did: SAMPLE_DID });
      };

      await assert.rejects(
        () =>
          fetchProtectedResource({
            authServerUrl: 'http://auth-server:3000',
            token: '   ',
            fetchFn: mockFetch,
          }),
        /token/i
      );
      await assert.rejects(
        () =>
          fetchProtectedResource({
            authServerUrl: '',
            token: 'jwt.token.value',
            fetchFn: mockFetch,
          }),
        /authServerUrl/i
      );
      assert.equal(called, false);
    });

    it('surfaces HTTP 401 errors and rejects responses missing did', async () => {
      // Confirm 401 responses surface their HTTP status and server message.
      await assert.rejects(
        () =>
          fetchProtectedResource({
            authServerUrl: 'http://auth-server:3000',
            token: 'bad.jwt.token',
            fetchFn: async () => makeJsonResponse(401, { error: 'Unauthorized.' }),
          }),
        /401.*Unauthorized/
      );

      // Confirm 200 payloads lacking the authenticated did claim are rejected.
      await assert.rejects(
        () =>
          fetchProtectedResource({
            authServerUrl: 'http://auth-server:3000',
            token: 'jwt.token.value',
            fetchFn: async () => makeJsonResponse(200, { message: 'missing did' }),
          }),
        /did/i
      );
    });
  });
});
