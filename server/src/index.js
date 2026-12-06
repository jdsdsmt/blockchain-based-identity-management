const express = require('express');
const { createClient } = require('redis');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { createChallengeRouter } = require('./challenge');
const { createVerifyRouter, createRegistryClient } = require('./verify');
const { createAuthMiddleware } = require('./authMiddleware');
const { createProtectedRouter } = require('./protected');

const PORT = process.env.PORT || 3000;
const DEPLOYMENT_FILE = process.env.DEPLOYMENT_FILE || '/app/contracts/deployment.json';
const RPC_URL = process.env.RPC_URL || 'http://blockchain:8545';

// Domain bound into every signed challenge. Challenge and verify MUST use the same value.
const AUTH_DOMAIN = process.env.AUTH_DOMAIN || 'auth-server';

// Key for signing session tokens. If none is configured, generate a random one
// (tokens then stop working whenever the server restarts, which is fine for local dev).
let JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET) {
  JWT_SECRET = crypto.randomBytes(32).toString('hex');
  console.warn('JWT_SECRET not set; using a random secret for this run.');
}

const app = express();

// Parse JSON request bodies (needed for POST /auth/challenge and /auth/verify).
app.use(express.json());

// Connect to Redis; never crash if it is temporarily unavailable.
const redisClient = createClient({ url: process.env.REDIS_URL });
redisClient.on('error', (err) => console.error('Redis connection error:', err.message));
redisClient.on('connect', () => console.log('Connected to Redis.'));
redisClient.connect().catch((err) => console.error('Redis connect() rejected:', err.message));

// Optional: read deployment metadata when available.
let deploymentInfo = null;
try {
  if (fs.existsSync(DEPLOYMENT_FILE)) {
    deploymentInfo = JSON.parse(fs.readFileSync(DEPLOYMENT_FILE, 'utf8'));
    console.log('Loaded deployment metadata from', path.resolve(DEPLOYMENT_FILE));
  }
} catch (err) {
  console.warn('Could not parse deployment file:', err.message);
}

// Connect to the IdentityRegistry contract (only possible once it has been deployed).
let registry = null;
if (deploymentInfo && deploymentInfo.contractAddress) {
  registry = createRegistryClient({ rpcUrl: RPC_URL, contractAddress: deploymentInfo.contractAddress });
} else {
  console.warn('No contract address found; /auth/verify will return 503 until deployed.');
}

app.get('/health', (req, res) => {
  res.status(200).json({ status: 'ok' });
});

// Challenge-response login: POST /auth/challenge (Issue #5).
app.use('/auth', createChallengeRouter(redisClient, { domain: AUTH_DOMAIN }));

// Challenge-response login: POST /auth/verify (Issue #7).
app.use('/auth', createVerifyRouter({
  redisClient,
  getRegistry: () => registry,
  domain: AUTH_DOMAIN,
  jwtSecret: JWT_SECRET,
}));

// Protected resource API: GET /api/protected-resource (Issue #8).
const authMiddleware = createAuthMiddleware({ jwtSecret: JWT_SECRET, domain: AUTH_DOMAIN });
app.use('/api', createProtectedRouter({ authMiddleware }));

app.listen(PORT, () => {
  console.log(`Auth server listening on port ${PORT}`);
  if (deploymentInfo) {
    console.log('Deployment address:', deploymentInfo.contractAddress);
  }
});



