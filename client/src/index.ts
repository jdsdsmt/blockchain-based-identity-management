#!/usr/bin/env node
import { parseArgs as nodeParseArgs } from 'node:util';
import { zeroAddress } from 'viem';

import { type WalletConfig, getConfig } from './config';
import { generateKeypair, loadKeyfile, saveKeyfile } from './keyfile';
import {
  createClients,
  ensureGasBalance,
  readDeploymentAddress,
  registerIdentity,
  resolveIdentity,
} from './registry';

export const HELP_TEXT = [
  'Usage: wallet <command> [options]',
  '',
  'Commands:',
  '  register [--metadata "<text>"] [--force]   Generate a secp256k1 keypair and register DID on-chain',
  '  info                                       Display local DID, address, and on-chain status',
  '  help                                       Show this help message',
].join('\n');

export type ParsedCommand =
  | { command: 'help' }
  | { command: 'info' }
  | { command: 'register'; metadata: string; force: boolean };

export interface OutputStream {
  write(chunk: string): unknown;
}

export interface CliDeps {
  config: WalletConfig;
  generateKeypair: typeof generateKeypair;
  saveKeyfile: typeof saveKeyfile;
  loadKeyfile: typeof loadKeyfile;
  readDeploymentAddress: typeof readDeploymentAddress;
  createClients: typeof createClients;
  ensureGasBalance: typeof ensureGasBalance;
  registerIdentity: typeof registerIdentity;
  resolveIdentity: typeof resolveIdentity;
  stdout: OutputStream;
  stderr: OutputStream;
}

export function parseArgs(argv: string[]): ParsedCommand {
  if (argv.length === 0) {
    return { command: 'help' };
  }

  const [cmd, ...rest] = argv;
  if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
    nodeParseArgs({ args: rest, options: {}, allowPositionals: false, strict: true });
    return { command: 'help' };
  }

  if (cmd === 'info') {
    nodeParseArgs({ args: rest, options: {}, allowPositionals: false, strict: true });
    return { command: 'info' };
  }

  if (cmd === 'register') {
    const { values } = nodeParseArgs({
      args: rest,
      options: {
        metadata: { type: 'string', default: '' },
        force: { type: 'boolean', default: false },
      },
      allowPositionals: false,
      strict: true,
    });
    return {
      command: 'register',
      metadata: values.metadata,
      force: values.force,
    };
  }

  throw new Error(`Unknown command: ${cmd}. Run "wallet help" for usage.`);
}

function resolveDeps(deps: Partial<CliDeps> = {}): CliDeps {
  return {
    config: deps.config ?? getConfig(),
    generateKeypair: deps.generateKeypair ?? generateKeypair,
    saveKeyfile: deps.saveKeyfile ?? saveKeyfile,
    loadKeyfile: deps.loadKeyfile ?? loadKeyfile,
    readDeploymentAddress: deps.readDeploymentAddress ?? readDeploymentAddress,
    createClients: deps.createClients ?? createClients,
    ensureGasBalance: deps.ensureGasBalance ?? ensureGasBalance,
    registerIdentity: deps.registerIdentity ?? registerIdentity,
    resolveIdentity: deps.resolveIdentity ?? resolveIdentity,
    stdout: deps.stdout ?? process.stdout,
    stderr: deps.stderr ?? process.stderr,
  };
}

async function handleRegister(
  parsed: Extract<ParsedCommand, { command: 'register' }>,
  d: CliDeps
): Promise<void> {
  const keypair = d.generateKeypair();
  // Save first so an existing keyfile without --force aborts before hitting RPC.
  const saved = d.saveKeyfile(d.config.keyfilePath, keypair, { force: parsed.force });

  const contractAddress = d.readDeploymentAddress(d.config.deploymentFile);
  const { publicClient, walletClient } = d.createClients({
    rpcUrl: d.config.rpcUrl,
    privateKey: keypair.privateKey,
  });
  if (!walletClient) {
    throw new Error('Failed to initialize wallet client for registration.');
  }

  await d.ensureGasBalance({ publicClient, address: keypair.address });

  const reg = await d.registerIdentity({
    publicClient,
    walletClient,
    contractAddress,
    did: keypair.did,
    signer: keypair.address,
    metadata: parsed.metadata,
  });

  d.saveKeyfile(
    d.config.keyfilePath,
    { ...saved, contractAddress, txHash: reg.txHash, metadata: parsed.metadata },
    { force: true }
  );

  // Never print `privateKey` to terminal output.
  d.stdout.write(
    [
      'DID registered successfully.',
      `  DID:              ${keypair.did}`,
      `  Address:          ${keypair.address}`,
      `  Contract:         ${contractAddress}`,
      `  Tx Hash:          ${reg.txHash}`,
      `  Keyfile:          ${d.config.keyfilePath}`,
      '',
    ].join('\n')
  );
}

async function handleInfo(d: CliDeps): Promise<void> {
  const wallet = d.loadKeyfile(d.config.keyfilePath);
  const lines = [
    `DID:              ${wallet.did}`,
    `Address:          ${wallet.address}`,
    `Keyfile:          ${d.config.keyfilePath}`,
  ];

  if (wallet.createdAt) {
    lines.push(`Created At:       ${wallet.createdAt}`);
  }
  if (wallet.txHash) {
    lines.push(`Registration Tx:  ${wallet.txHash}`);
  }

  try {
    const contractAddress =
      wallet.contractAddress || d.readDeploymentAddress(d.config.deploymentFile);
    const { publicClient } = d.createClients({ rpcUrl: d.config.rpcUrl });
    const identity = await d.resolveIdentity({
      publicClient,
      contractAddress,
      did: wallet.did,
    });

    lines.push(`Contract:         ${contractAddress}`);
    if (identity?.owner && identity.owner !== zeroAddress) {
      lines.push(`On-Chain Status:  ${identity.active ? 'active' : 'revoked'}`);
      lines.push(`Owner:            ${identity.owner}`);
      lines.push(`Signer:           ${identity.signer}`);
      lines.push(`Metadata:         ${identity.metadata}`);
    } else {
      lines.push('On-Chain Status:  not registered');
    }
  } catch (err) {
    lines.push(`On-Chain Status:  unavailable (${(err as Error).message})`);
  }

  d.stdout.write(`${lines.join('\n')}\n`);
}

export async function runCliCommand(
  argv: string[],
  deps: Partial<CliDeps> = {}
): Promise<number> {
  const d = resolveDeps(deps);
  try {
    const parsed = parseArgs(argv);
    if (parsed.command === 'help') {
      d.stdout.write(`${HELP_TEXT}\n`);
    } else if (parsed.command === 'register') {
      await handleRegister(parsed, d);
    } else if (parsed.command === 'info') {
      await handleInfo(d);
    }
    return 0;
  } catch (err) {
    d.stderr.write(`Error: ${(err as Error).message}\n`);
    return 1;
  }
}

if (require.main === module) {
  runCliCommand(process.argv.slice(2))
    .then((code) => process.exit(code))
    .catch((err) => {
      console.error(`Fatal error: ${(err as Error).message}`);
      process.exit(1);
    });
}
