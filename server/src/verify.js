/*
 * verify.js
 * Signature verification + session token for the DID login (Issue #7).
 *
 * This is the second half of the challenge-response login:
 *   1. Client already got a nonce from POST /auth/challenge (challenge.js).
 *   2. Client signs the challenge message with its private key and sends
 *      { did, nonce, signature } to POST /auth/verify.
 *   3. This file:
 *        a. burns the nonce in Redis (single use, must match the DID, not expired)
 *        b. rebuilds the exact message the client signed
 *        c. recovers the signer's address from the signature
 *        d. asks the IdentityRegistry contract if that address is the DID's
 *           active signer (isAuthorizedSigner)
 *        e. returns a short-lived JWT if everything checks out
 *   Any failure returns 401 Unauthorized.
 *
 * Security notes:
 *   - The nonce is consumed BEFORE the signature is checked, so a failed
 *     attempt still burns it. An attacker can't retry the same nonce.
 *   - The message includes our own domain (filled in by the server, not the
 *     client), so a signature collected by a fake site won't verify here (MITM).
 *   - Error responses are generic on purpose so attackers can't tell which
 *     check failed; the specific reason is only logged on the server.
 */

const crypto = require('crypto');
const express = require('express');
const jwt = require('jsonwebtoken');
const { createPublicClient, http, recoverMessageAddress } = require('viem');
const { consumeChallenge, isValidDid } = require('./challenge');

//how long a login token lasts, in seconds (15 minutes)
const TOKEN_TTL_SECONDS = 15 * 60;

//a signature is 65 bytes = 0x + 130 hex characters
const SIGNATURE_PATTERN = /^0x[0-9a-fA-F]{130}$/;

//only the one contract function the server needs
const REGISTRY_ABI = [
  {
    type: 'function',
    name: 'isAuthorizedSigner',
    stateMutability: 'view',
    inputs: [
      { name: 'did', type: 'string' },
      { name: 'candidate', type: 'address' },
    ],
    outputs: [{ name: '', type: 'bool' }],
  },
];

/*
 * Builds the exact message the client signs. MUST stay identical to
 * buildChallengeMessage in client/src/auth.ts or every login will fail.
 */
function buildChallengeMessage({ did, domain, nonce, issuedAt }) {
  return [
    'DID Authentication Challenge',
    `DID: ${did}`,
    `Domain: ${domain}`,
    `Nonce: ${nonce}`,
    `Issued At: ${issuedAt}`,
  ].join('\n');
}

/*
 * Small wrapper around the IdentityRegistry contract.
 * Reads are free (no transaction/gas), just an RPC call to the blockchain.
 */
function createRegistryClient({ rpcUrl, contractAddress }) {
  const client = createPublicClient({ transport: http(rpcUrl) });
  return {
    async isAuthorizedSigner(did, candidate) {
      return client.readContract({
        address: contractAddress,
        abi: REGISTRY_ABI,
        functionName: 'isAuthorizedSigner',
        args: [did, candidate],
      });
    },
  };
}

/*
 * Builds the Express router for POST /auth/verify.
 * Dependencies are passed in so the tests can use a fake Redis and fake registry.
 *   redisClient - connected Redis client (same one challenge.js uses)
 *   getRegistry - function returning the registry client, or null if the
 *                 contract isn't deployed / configured yet
 *   domain      - must match the domain the challenge endpoint hands out
 *   jwtSecret   - key used to sign session tokens
 */
function createVerifyRouter({ redisClient, getRegistry, domain, jwtSecret, tokenTtlSeconds }) {
  const ttl = tokenTtlSeconds || TOKEN_TTL_SECONDS;
  const router = express.Router();

  //one generic response for every auth failure (don't reveal which check failed)
  function reject(res, reason, did) {
    console.warn(`Login rejected for ${did || 'unknown DID'}: ${reason}`);
    return res.status(401).json({ error: 'Authentication failed.' });
  }

  router.post('/verify', async (req, res) => {
    const { did, nonce, signature } = req.body || {};

    //1. basic input checks before doing any real work
    if (!isValidDid(did)) return reject(res, 'invalid_did', null);
    if (typeof nonce !== 'string') return reject(res, 'invalid_nonce', did);
    if (typeof signature !== 'string' || !SIGNATURE_PATTERN.test(signature)) {
      return reject(res, 'invalid_signature_format', did);
    }

    //server-side problems are 503, not 401, so the client knows to retry later
    const registry = getRegistry();
    if (!redisClient.isReady || !registry) {
      return res.status(503).json({ error: 'Authentication service unavailable, try again shortly.' });
    }

    try {
      //2. burn the nonce: must exist, be unexpired, unused, and belong to this DID
      const challenge = await consumeChallenge(redisClient, nonce, did);
      if (!challenge.ok) return reject(res, challenge.reason, did);

      //3. rebuild the exact message the client should have signed
      //   (domain comes from OUR config, not the request, for MITM protection)
      const message = buildChallengeMessage({ did, domain, nonce, issuedAt: challenge.issuedAt });

      //4. recover which address actually produced this signature
      let recovered;
      try {
        recovered = await recoverMessageAddress({ message, signature });
      } catch (err) {
        return reject(res, 'unrecoverable_signature', did);
      }

      //5. ask the blockchain: is this address the active signer for this DID?
      //   (false if the DID doesn't exist, was revoked, or the key was rotated)
      let authorized;
      try {
        authorized = await registry.isAuthorizedSigner(did, recovered);
      } catch (err) {
        console.error('Registry lookup failed:', err.message);
        return res.status(503).json({ error: 'Authentication service unavailable, try again shortly.' });
      }
      if (!authorized) return reject(res, 'signer_not_authorized', did);

      //6. success: issue a short-lived signed session token (JWT)
      const token = jwt.sign(
        { sub: did, signer: recovered },
        jwtSecret,
        {
          algorithm: 'HS256',
          expiresIn: ttl,
          issuer: domain,
          audience: domain,
          jwtid: crypto.randomUUID(), // unique id per token
        }
      );

      console.log(`Login succeeded for ${did}`);
      return res.status(200).json({ token, expiresIn: ttl });
    } catch (err) {
      console.error('Verification failed unexpectedly:', err.message);
      return res.status(500).json({ error: 'Could not complete authentication.' });
    }
  });

  return router;
}

module.exports = {
  createVerifyRouter,
  createRegistryClient,
  buildChallengeMessage,
  TOKEN_TTL_SECONDS,
};



