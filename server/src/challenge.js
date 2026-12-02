/*
 * challenge.js
 * Challenge generation for the DID challenge-response login (Issue #5).
 *
 * Login flow this file supports:
 *   1. Client sends POST /auth/challenge with its DID.
 *   2. Server generates a random nonce, stores it in Redis for 60 seconds,
 *      and sends it back.
 *   3. Client signs the challenge with its private key.
 *   4. The verify step (next issue) calls consumeChallenge() to make sure the
 *      nonce is real, unexpired, unused and was issued to that DID, then checks
 *      the signature against the IdentityRegistry contract.
 *
 * Security notes:
 *   - Nonces come from crypto.randomBytes (a CSPRNG), never Math.random().
 *   - Redis deletes each nonce automatically after the TTL (time expiry).
 *   - consumeChallenge uses GETDEL, which reads and deletes in ONE atomic step,
 *     so a nonce can only ever be used once (replay prevention), even if two
 *     requests arrive at the same moment.
 *   - domain + issuedAt are returned so the client can sign them too. Binding
 *     the signature to our domain is what stops a fake site from relaying our
 *     challenge (MITM defense from the proposal).
 */

const crypto = require('crypto');
const express = require('express');

//how long a challenge stays valid, in seconds (Issue #5 says 60)
const CHALLENGE_TTL_SECONDS = 60;

//32 random bytes = 64 hex characters (issue requires at least 16 bytes)
const NONCE_BYTES = 32;

//name of this server that goes into the signed message (MITM / domain binding)
const DEFAULT_DOMAIN = process.env.AUTH_DOMAIN || 'auth-server';

//all challenge keys in Redis start with this so they are easy to find
const KEY_PREFIX = 'challenge:';

//basic DID format check, e.g. did:zero:alice  (did:<method>:<identifier>)
const DID_PATTERN = /^did:[a-z0-9]+:[A-Za-z0-9._:%-]+$/;
const MAX_DID_LENGTH = 256;



//returns true if the value looks like a valid DID string
function isValidDid(did) {
  return typeof did === 'string' && did.length <= MAX_DID_LENGTH && DID_PATTERN.test(did);
}




//generates a cryptographically secure random nonce as a hex string
function generateNonce() {
  return crypto.randomBytes(NONCE_BYTES).toString('hex');
}




/*
 * Builds the Express router for /auth/challenge.
 * redisClient is passed in (instead of imported) so the tests can use a fake one.
 */
function createChallengeRouter(redisClient, options = {}) {
  const ttl = options.ttlSeconds || CHALLENGE_TTL_SECONDS;
  const domain = options.domain || DEFAULT_DOMAIN;
  const router = express.Router();

  router.post('/challenge', async (req, res) => {
    const did = req.body && req.body.did;

    //reject missing or malformed DIDs before touching Redis
    if (!isValidDid(did)) {
      return res.status(400).json({ error: 'A valid "did" string is required (e.g. did:zero:alice).' });
    }

    //if Redis is down we cannot guarantee single use, so refuse instead of guessing
    if (!redisClient.isReady) {
      return res.status(503).json({ error: 'Challenge store unavailable, try again shortly.' });
    }

    try {
      const nonce = generateNonce();
      const issuedAt = new Date().toISOString();

      //store nonce -> DID with a strict expiry
      //EX = auto-delete after ttl seconds, NX = only set if the key doesn't already exist
      const stored = await redisClient.set(
        KEY_PREFIX + nonce,
        JSON.stringify({ did, issuedAt }),
        { EX: ttl, NX: true }
      );

      //NX failed = nonce collision (practically impossible with 32 random bytes)
      if (stored !== 'OK') {
        return res.status(500).json({ error: 'Could not issue challenge, please retry.' });
      }

      //response format from Issue #5, plus domain/issuedAt for the signed message
      return res.status(200).json({ nonce, expiresIn: ttl, domain, issuedAt });
    } catch (err) {
      console.error('Challenge generation failed:', err.message);
      return res.status(500).json({ error: 'Could not issue challenge.' });
    }
  });

  return router;
}




/*
 * For the verify step: checks and burns a nonce in one atomic Redis call.
 * Returns { ok: true, issuedAt } if the nonce was valid for this DID,
 * otherwise { ok: false, reason }.
 * The nonce is deleted either way, so it can never be tried again.
 */
async function consumeChallenge(redisClient, nonce, did) {
  //nonces we issue are always exactly 64 lowercase hex characters
  if (typeof nonce !== 'string' || !/^[0-9a-f]{64}$/.test(nonce)) {
    return { ok: false, reason: 'invalid_nonce' };
  }

  //GETDEL: read and delete together, so two requests can't both use it
  const raw = await redisClient.getDel(KEY_PREFIX + nonce);

  //null = never issued, already used, or expired (Redis removed it)
  if (raw === null || raw === undefined) {
    return { ok: false, reason: 'expired_or_used' };
  }

  //nonce must belong to the DID that is trying to log in
  const record = JSON.parse(raw);
  if (record.did !== did) {
    return { ok: false, reason: 'did_mismatch' };
  }

  return { ok: true, issuedAt: record.issuedAt };
}



module.exports = {
  createChallengeRouter,
  consumeChallenge,
  generateNonce,
  isValidDid,
  CHALLENGE_TTL_SECONDS,
};