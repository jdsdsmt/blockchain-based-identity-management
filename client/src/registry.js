const fs = require('node:fs');
const path = require('node:path');
const {
  createPublicClient,
  createWalletClient,
  http,
  isAddress,
  parseEther,
  toHex,
} = require('viem');
const { privateKeyToAccount } = require('viem/accounts');
const { foundry } = require('viem/chains');

const { IDENTITY_REGISTRY_ABI } = require('./config');

const DEFAULT_GAS_FUNDING_WEI = parseEther('1');

/**
 * Reads and validates the deployed IdentityRegistry contract address from deployment.json.
 * @param {string} deploymentFile
 * @returns {string}
 */
function readDeploymentAddress(deploymentFile) {
  const resolved = path.resolve(deploymentFile);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Deployment file not found at ${resolved}`);
  }

  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(resolved, 'utf8'));
  } catch (err) {
    throw new Error(`Invalid JSON in deployment file at ${resolved}: ${err.message}`);
  }

  const address = parsed && parsed.contractAddress;
  if (typeof address !== 'string' || !isAddress(address)) {
    throw new Error(
      `Invalid or missing contractAddress in deployment file at ${resolved}`
    );
  }

  return address;
}

/**
 * Creates viem public and (optional) wallet clients configured for the local Foundry/Anvil node.
 * @param {{ rpcUrl: string, privateKey?: string }} options
 * @returns {{ publicClient: object, walletClient?: object }}
 */
function createClients({ rpcUrl, privateKey }) {
  const transport = http(rpcUrl);
  const publicClient = createPublicClient({
    chain: foundry,
    transport,
  });

  if (!privateKey) {
    return { publicClient };
  }

  const account = privateKeyToAccount(privateKey);
  const walletClient = createWalletClient({
    account,
    chain: foundry,
    transport,
  });

  return { publicClient, walletClient };
}

/**
 * Funds an address on local Anvil via anvil_setBalance if its ETH balance is zero.
 * @param {{ publicClient: object, address: string, amountWei?: bigint }} options
 * @returns {Promise<{ funded: boolean, balance: bigint }>}
 */
async function ensureGasBalance({
  publicClient,
  address,
  amountWei = DEFAULT_GAS_FUNDING_WEI,
}) {
  const balance = await publicClient.getBalance({ address });
  if (balance > 0n) {
    return { funded: false, balance };
  }

  await publicClient.request({
    method: 'anvil_setBalance',
    params: [address, toHex(amountWei)],
  });

  return { funded: true, balance: amountWei };
}

/**
 * Queries IdentityRegistry.resolve(did) on-chain.
 * @param {{ publicClient: object, contractAddress: string, did: string }} options
 * @returns {Promise<object>}
 */
async function resolveIdentity({ publicClient, contractAddress, did }) {
  return publicClient.readContract({
    address: contractAddress,
    abi: IDENTITY_REGISTRY_ABI,
    functionName: 'resolve',
    args: [did],
  });
}

/**
 * Formats known IdentityRegistry revert errors into clear messages.
 * @param {Error} err
 * @param {string} did
 * @returns {Error}
 */
function formatContractError(err, did) {
  const msg = err && err.message ? err.message : String(err);
  if (/AlreadyRegistered/i.test(msg)) {
    return new Error(`DID ${did} is already registered on-chain.`);
  }
  if (/EmptyDID/i.test(msg)) {
    return new Error('Registration rejected: DID cannot be empty.');
  }
  if (/ZeroAddress/i.test(msg)) {
    return new Error('Registration rejected: signer cannot be the zero address.');
  }
  return err instanceof Error ? err : new Error(msg);
}

/**
 * Registers a DID on-chain via IdentityRegistry.register and confirms state via resolve & isAuthorizedSigner.
 * @param {{
 *   publicClient: object,
 *   walletClient: object,
 *   contractAddress: string,
 *   did: string,
 *   signer: string,
 *   metadata?: string,
 * }} options
 */
async function registerIdentity({
  publicClient,
  walletClient,
  contractAddress,
  did,
  signer,
  metadata = '',
}) {
  let txHash;
  try {
    txHash = await walletClient.writeContract({
      address: contractAddress,
      abi: IDENTITY_REGISTRY_ABI,
      functionName: 'register',
      args: [did, signer, metadata],
    });
  } catch (err) {
    throw formatContractError(err, did);
  }

  const receipt = await publicClient.waitForTransactionReceipt({ hash: txHash });
  if (receipt.status !== 'success') {
    throw new Error(
      `Registration transaction ${txHash} failed with status: ${receipt.status}`
    );
  }

  const [identity, authorized] = await Promise.all([
    resolveIdentity({ publicClient, contractAddress, did }),
    publicClient.readContract({
      address: contractAddress,
      abi: IDENTITY_REGISTRY_ABI,
      functionName: 'isAuthorizedSigner',
      args: [did, signer],
    }),
  ]);

  if (!identity || !identity.active || !authorized) {
    throw new Error(
      `Failed to confirm on-chain registration for ${did} (active=${Boolean(
        identity && identity.active
      )}, authorized=${Boolean(authorized)})`
    );
  }

  return {
    txHash,
    blockNumber: receipt.blockNumber,
    identity,
    authorized,
  };
}

module.exports = {
  DEFAULT_GAS_FUNDING_WEI,
  readDeploymentAddress,
  createClients,
  ensureGasBalance,
  resolveIdentity,
  registerIdentity,
};
