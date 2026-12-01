import fs from 'node:fs';
import path from 'node:path';
import {
  type Address,
  type Hex,
  createPublicClient,
  createWalletClient,
  http,
  isAddress,
  parseEther,
  toHex,
} from 'viem';
import { privateKeyToAccount } from 'viem/accounts';
import { foundry } from 'viem/chains';

import { IDENTITY_REGISTRY_ABI } from './config';

export const DEFAULT_GAS_FUNDING_WEI = parseEther('1');

export interface OnChainIdentity {
  owner: Address;
  signer: Address;
  metadata: string;
  active: boolean;
  created: bigint;
  updated: bigint;
}

export interface RegistryPublicClient {
  getBalance(args: { address: Address }): Promise<bigint>;
  request(args: { method: string; params?: unknown[] }): Promise<unknown>;
  waitForTransactionReceipt(args: { hash: Hex }): Promise<{
    transactionHash: Hex;
    status: string;
    blockNumber: bigint;
  }>;
  readContract(args: {
    address: Address;
    abi: typeof IDENTITY_REGISTRY_ABI;
    functionName: 'resolve' | 'isAuthorizedSigner';
    args: readonly unknown[];
  }): Promise<unknown>;
}

export interface RegistryWalletClient {
  writeContract(args: {
    address: Address;
    abi: typeof IDENTITY_REGISTRY_ABI;
    functionName: 'register';
    args: readonly [string, Address, string];
  }): Promise<Hex>;
}

export function readDeploymentAddress(deploymentFile: string): Address {
  const resolved = path.resolve(deploymentFile);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Deployment file not found at ${resolved}`);
  }

  let parsed: { contractAddress?: unknown };
  try {
    parsed = JSON.parse(fs.readFileSync(resolved, 'utf8'));
  } catch (err) {
    throw new Error(`Invalid JSON in deployment file at ${resolved}: ${(err as Error).message}`);
  }

  if (typeof parsed?.contractAddress !== 'string' || !isAddress(parsed.contractAddress)) {
    throw new Error(`Invalid or missing contractAddress in deployment file at ${resolved}`);
  }

  return parsed.contractAddress;
}

export function createClients(options: { rpcUrl: string; privateKey?: Hex }): {
  publicClient: RegistryPublicClient;
  walletClient?: RegistryWalletClient;
} {
  const transport = http(options.rpcUrl);
  const publicClient = createPublicClient({
    chain: foundry,
    transport,
  }) as unknown as RegistryPublicClient;

  if (!options.privateKey) {
    return { publicClient };
  }

  const walletClient = createWalletClient({
    account: privateKeyToAccount(options.privateKey),
    chain: foundry,
    transport,
  }) as unknown as RegistryWalletClient;

  return { publicClient, walletClient };
}

// Seed local Anvil gas so the new key can submit register() and become `owner = msg.sender`.
export async function ensureGasBalance({
  publicClient,
  address,
  amountWei = DEFAULT_GAS_FUNDING_WEI,
}: {
  publicClient: Pick<RegistryPublicClient, 'getBalance' | 'request'>;
  address: Address;
  amountWei?: bigint;
}): Promise<{ funded: boolean; balance: bigint }> {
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

export async function resolveIdentity({
  publicClient,
  contractAddress,
  did,
}: {
  publicClient: Pick<RegistryPublicClient, 'readContract'>;
  contractAddress: Address;
  did: string;
}): Promise<OnChainIdentity> {
  return (await publicClient.readContract({
    address: contractAddress,
    abi: IDENTITY_REGISTRY_ABI,
    functionName: 'resolve',
    args: [did],
  })) as OnChainIdentity;
}

function formatContractError(err: unknown, did: string): Error {
  const msg = err instanceof Error ? err.message : String(err);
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

// Submit IdentityRegistry.register, await receipt, and verify on-chain state.
export async function registerIdentity({
  publicClient,
  walletClient,
  contractAddress,
  did,
  signer,
  metadata = '',
}: {
  publicClient: Pick<RegistryPublicClient, 'waitForTransactionReceipt' | 'readContract'>;
  walletClient: RegistryWalletClient;
  contractAddress: Address;
  did: string;
  signer: Address;
  metadata?: string;
}): Promise<{
  txHash: Hex;
  blockNumber: bigint;
  identity: OnChainIdentity;
  authorized: boolean;
}> {
  let txHash: Hex;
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
    throw new Error(`Registration transaction ${txHash} failed with status: ${receipt.status}`);
  }

  const [identity, authorized] = await Promise.all([
    resolveIdentity({ publicClient, contractAddress, did }),
    publicClient.readContract({
      address: contractAddress,
      abi: IDENTITY_REGISTRY_ABI,
      functionName: 'isAuthorizedSigner',
      args: [did, signer],
    }) as Promise<boolean>,
  ]);

  if (!identity?.active || !authorized) {
    throw new Error(
      `Failed to confirm on-chain registration for ${did} (active=${Boolean(
        identity?.active
      )}, authorized=${Boolean(authorized)})`
    );
  }

  return { txHash, blockNumber: receipt.blockNumber, identity, authorized };
}
