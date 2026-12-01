const fs = require('node:fs');
const path = require('node:path');
const { isAddress } = require('viem');
const { generatePrivateKey, privateKeyToAccount } = require('viem/accounts');

const PRIVATE_KEY_RE = /^0x[0-9a-f]{64}$/i;

/**
 * Generates a new secp256k1 keypair and derives its did:zero identifier.
 * @returns {{ did: string, address: string, privateKey: string }}
 */
function generateKeypair() {
  const privateKey = generatePrivateKey();
  const account = privateKeyToAccount(privateKey);
  const address = account.address.toLowerCase();
  return {
    did: `did:zero:${address}`,
    address,
    privateKey,
  };
}

/**
 * Validates that a parsed keyfile object contains the required identity fields.
 * @param {unknown} data
 * @param {string} sourcePath
 * @returns {Record<string, unknown>}
 */
function validateKeyfileData(data, sourcePath) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error(`Malformed keyfile at ${sourcePath}: expected JSON object`);
  }

  const missing = ['did', 'address', 'privateKey'].filter(
    (field) => typeof data[field] !== 'string' || data[field].length === 0
  );
  if (missing.length > 0) {
    throw new Error(
      `Malformed keyfile at ${sourcePath}: missing required field(s): ${missing.join(', ')}`
    );
  }

  if (!isAddress(data.address)) {
    throw new Error(`Malformed keyfile at ${sourcePath}: invalid EVM address`);
  }
  if (!PRIVATE_KEY_RE.test(data.privateKey)) {
    throw new Error(`Malformed keyfile at ${sourcePath}: invalid private key format`);
  }

  return data;
}

/**
 * Persists identity data to disk with 0600 permissions.
 * Refuses to overwrite an existing keyfile unless force is true.
 * @param {string} keyfilePath
 * @param {object} data
 * @param {{ force?: boolean }} [options]
 * @returns {object}
 */
function saveKeyfile(keyfilePath, data, { force = false } = {}) {
  const resolved = path.resolve(keyfilePath);
  if (fs.existsSync(resolved) && !force) {
    throw new Error(
      `Keyfile already exists at ${resolved}. Re-run with --force to overwrite.`
    );
  }

  validateKeyfileData(data, resolved);

  const payload = {
    ...data,
    createdAt: data.createdAt || new Date().toISOString(),
  };

  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, `${JSON.stringify(payload, null, 2)}\n`, {
    encoding: 'utf8',
    mode: 0o600,
  });

  if (process.platform !== 'win32') {
    fs.chmodSync(resolved, 0o600);
  }

  return payload;
}

/**
 * Loads and validates an existing keyfile from disk.
 * @param {string} keyfilePath
 * @returns {object}
 */
function loadKeyfile(keyfilePath) {
  const resolved = path.resolve(keyfilePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Keyfile not found at ${resolved}. Run "wallet register" first.`);
  }

  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(resolved, 'utf8'));
  } catch (err) {
    throw new Error(`Invalid JSON in keyfile at ${resolved}: ${err.message}`);
  }

  return validateKeyfileData(parsed, resolved);
}

module.exports = {
  generateKeypair,
  saveKeyfile,
  loadKeyfile,
};
