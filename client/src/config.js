const path = require('path');

const DEFAULT_RPC_URL = 'http://blockchain:8545';
const DEFAULT_DEPLOYMENT_FILE = '/app/contracts/deployment.json';
const DEFAULT_KEYFILE_PATH = path.resolve(process.cwd(), 'data', 'wallet.json');

/**
 * Loads runtime wallet configuration from environment variables with defaults.
 * @param {NodeJS.ProcessEnv} [env=process.env]
 * @returns {{ rpcUrl: string, deploymentFile: string, keyfilePath: string }}
 */
function getConfig(env = process.env) {
  return {
    rpcUrl: env.RPC_URL || DEFAULT_RPC_URL,
    deploymentFile: env.DEPLOYMENT_FILE || DEFAULT_DEPLOYMENT_FILE,
    keyfilePath: env.KEYFILE_PATH || DEFAULT_KEYFILE_PATH,
  };
}

// Minimal ABI matching contracts/src/IdentityRegistry.sol
const IDENTITY_REGISTRY_ABI = [
  {
    type: 'function',
    name: 'register',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'did', type: 'string' },
      { name: 'signer', type: 'address' },
      { name: 'metadata', type: 'string' },
    ],
    outputs: [],
  },
  {
    type: 'function',
    name: 'resolve',
    stateMutability: 'view',
    inputs: [{ name: 'did', type: 'string' }],
    outputs: [
      {
        name: '',
        type: 'tuple',
        components: [
          { name: 'owner', type: 'address' },
          { name: 'signer', type: 'address' },
          { name: 'metadata', type: 'string' },
          { name: 'active', type: 'bool' },
          { name: 'created', type: 'uint64' },
          { name: 'updated', type: 'uint64' },
        ],
      },
    ],
  },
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
  {
    type: 'event',
    name: 'DIDRegistered',
    inputs: [
      { name: 'id', type: 'bytes32', indexed: true },
      { name: 'did', type: 'string', indexed: false },
      { name: 'owner', type: 'address', indexed: true },
      { name: 'signer', type: 'address', indexed: false },
    ],
  },
  { type: 'error', name: 'EmptyDID', inputs: [] },
  { type: 'error', name: 'ZeroAddress', inputs: [] },
  { type: 'error', name: 'AlreadyRegistered', inputs: [] },
  { type: 'error', name: 'NotRegistered', inputs: [] },
  { type: 'error', name: 'NotOwner', inputs: [] },
  { type: 'error', name: 'DIDIsRevoked', inputs: [] },
];

module.exports = {
  DEFAULT_RPC_URL,
  DEFAULT_DEPLOYMENT_FILE,
  DEFAULT_KEYFILE_PATH,
  getConfig,
  IDENTITY_REGISTRY_ABI,
};
