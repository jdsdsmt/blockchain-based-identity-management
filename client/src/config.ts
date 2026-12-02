import path from 'node:path';
import { parseAbi } from 'viem';

export interface WalletConfig {
  rpcUrl: string;
  deploymentFile: string;
  keyfilePath: string;
  authServerUrl: string;
  sessionPath: string;
}

// Default paths and endpoints used inside the Docker Compose network.
export const DEFAULT_RPC_URL = 'http://blockchain:8545';
export const DEFAULT_DEPLOYMENT_FILE = '/app/contracts/deployment.json';
export const DEFAULT_KEYFILE_PATH = path.resolve(process.cwd(), 'data', 'wallet.json');
export const DEFAULT_AUTH_SERVER_URL = 'http://auth-server:3000';

// Load wallet runtime configuration from environment variables with defaults.
export function getConfig(env: NodeJS.ProcessEnv = process.env): WalletConfig {
  const keyfilePath = env.KEYFILE_PATH || DEFAULT_KEYFILE_PATH;
  return {
    rpcUrl: env.RPC_URL || DEFAULT_RPC_URL,
    deploymentFile: env.DEPLOYMENT_FILE || DEFAULT_DEPLOYMENT_FILE,
    keyfilePath,
    authServerUrl: env.AUTH_SERVER_URL || DEFAULT_AUTH_SERVER_URL,
    sessionPath: env.SESSION_PATH || path.join(path.dirname(keyfilePath), 'session.json'),
  };
}

// Embed the IdentityRegistry ABI subset because deploy.sh writes `"abi": []` to deployment.json.
export const IDENTITY_REGISTRY_ABI = parseAbi([
  'struct Identity { address owner; address signer; string metadata; bool active; uint64 created; uint64 updated; }',
  'function register(string did, address signer, string metadata)',
  'function resolve(string did) view returns (Identity)',
  'function isAuthorizedSigner(string did, address candidate) view returns (bool)',
  'event DIDRegistered(bytes32 indexed id, string did, address indexed owner, address signer)',
  'error EmptyDID()',
  'error ZeroAddress()',
  'error AlreadyRegistered()',
  'error NotRegistered()',
  'error NotOwner()',
  'error DIDIsRevoked()',
]);
