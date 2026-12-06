/*
 * authMiddleware.js
 * Express middleware validating DID-bound Bearer JWTs.
 *
 * Security notes:
 *   - Pins HS256 to prevent algorithm-confusion and `alg: none` attacks.
 *   - Validates signature, expiration (`exp`), issuer/audience (`domain`), and
 *     ensures `sub` is a well-formed DID before allowing access.
 *   - Returns a generic 401 body for all authentication failures so attackers
 *     cannot distinguish which verification check failed.
 */

const jwt = require('jsonwebtoken');
const { isValidDid } = require('./challenge');

/**
 * Extract a Bearer token from an HTTP Authorization header.
 * @param {string | undefined} headerValue
 * @returns {string | null}
 */
function extractBearerToken(headerValue) {
  // Require a header with exactly two whitespace-separated tokens: "Bearer <jwt>".
  if (typeof headerValue !== 'string') return null;
  const parts = headerValue.trim().split(/\s+/);
  if (parts.length !== 2 || parts[0].toLowerCase() !== 'bearer' || !parts[1]) {
    return null;
  }
  return parts[1];
}

/**
 * Send a uniform 401 response while logging the specific failure server-side.
 */
function rejectUnauthorized(res, reason) {
  console.warn(`Protected resource request rejected: ${reason}`);
  return res.status(401).json({ error: 'Unauthorized.' });
}

/**
 * Create Express middleware enforcing a valid DID-bound Bearer JWT.
 * @param {{ jwtSecret: string, domain?: string }} options
 */
function createAuthMiddleware({ jwtSecret, domain }) {
  // Fail fast during startup if no signing secret was provided.
  if (typeof jwtSecret !== 'string' || jwtSecret.length === 0) {
    throw new Error('jwtSecret must be a non-empty string.');
  }

  // Pin HS256 and enforce domain-scoped issuer/audience claims when configured.
  const verifyOptions = {
    algorithms: ['HS256'],
    ...(domain ? { issuer: domain, audience: domain } : {}),
  };

  return function requireDidAuth(req, res, next) {
    // Extract the Bearer JWT from the Authorization header.
    const token = extractBearerToken(req.get('authorization'));
    if (!token) {
      return rejectUnauthorized(res, 'missing_or_malformed_authorization_header');
    }

    // Verify cryptographic signature, expiration, issuer, and audience.
    let claims;
    try {
      claims = jwt.verify(token, jwtSecret, verifyOptions);
    } catch (err) {
      return rejectUnauthorized(res, err.name || 'jwt_verification_failed');
    }

    // Ensure the token is bound to a syntactically valid DID subject.
    if (!claims || typeof claims !== 'object' || !isValidDid(claims.sub)) {
      return rejectUnauthorized(res, 'invalid_did_subject_claim');
    }

    // Attach verified identity claims for downstream route handlers.
    req.auth = {
      did: claims.sub,
      ...(typeof claims.signer === 'string' ? { signer: claims.signer } : {}),
      ...(typeof claims.jti === 'string' ? { jti: claims.jti } : {}),
    };

    return next();
  };
}

module.exports = {
  createAuthMiddleware,
  extractBearerToken,
};
