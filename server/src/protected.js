/*
 * protected.js
 * Sample protected resource API routes guarded by DID-bound JWT middleware (Issue #8).
 */

const express = require('express');

/**
 * Create the Express router for protected API resources.
 * @param {{ authMiddleware: import('express').RequestHandler }} options
 */
function createProtectedRouter({ authMiddleware }) {
  // Require an explicit auth middleware function so the route cannot be mounted unprotected.
  if (typeof authMiddleware !== 'function') {
    throw new Error('authMiddleware function is required.');
  }

  const router = express.Router();

  // Return sample protected data bound to the authenticated DID from req.auth.
  router.get('/protected-resource', authMiddleware, (req, res) => {
    return res.status(200).json({
      did: req.auth.did,
      ...(req.auth.signer ? { signer: req.auth.signer } : {}),
      resource: 'sample-protected-resource',
      message: 'Access granted to protected DID resource.',
      data: {
        classification: 'confidential',
        accessModel: 'zero-trust-did-jwt',
      },
      timestamp: new Date().toISOString(),
    });
  });

  return router;
}

module.exports = {
  createProtectedRouter,
};
