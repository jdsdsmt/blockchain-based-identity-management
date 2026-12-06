#!/usr/bin/env node
import { parseArgs as nodeParseArgs } from 'node:util';
import { zeroAddress } from 'viem';

import { authenticateWallet, fetchProtectedResource } from './auth';
import { type WalletConfig, getConfig } from './config';
import { generateKeypair, loadKeyfile, saveKeyfile } from './keyfile';
import {
  createClients,
  ensureGasBalance,
  readDeploymentAddress,
  registerIdentity,
  resolveIdentity,
} from './registry';
import { loadSession, saveSession } from './session';

export const HELP_TEXT = [
  'Usage: wallet <command> [options]',
  '',
  'Commands:',
  '  register [--metadata "<text>"] [--force]   Generate a secp256k1 keypair and register DID on-chain',
  '  login [--server <url>]                     Authenticate DID via challenge-response and store JWT',
  '  fetch-resource [--server <url>]            Access protected API resource using stored session JWT',
  '  info                                       Display local DID, address, and on-chain status',
  '  help                                       Show this help message',
].join('\n');

export type ParsedCommand =
  | { command: 'help' }
  | { command: 'info' }
  | { command: 'login'; serverUrl?: string }
  | { command: 'fetch-resource'; serverUrl?: string }
  | { command: 'register'; metadata: string; force: boolean };

export interface OutputStream {
  write(chunk: string): unknown;
}

export interface CliDeps {
  config: WalletConfig;
  generateKeypair: typeof generateKeypair;
  saveKeyfile: typeof saveKeyfile;
  loadKeyfile: typeof loadKeyfile;
  saveSession: typeof saveSession;
  loadSession: typeof loadSession;
  authenticateWallet: typeof authenticateWallet;
  fetchProtectedResource: typeof fetchProtectedResource;
  readDeploymentAddress: typeof readDeploymentAddress;
  createClients: typeof createClients;
  ensureGasBalance: typeof ensureGasBalance;
  registerIdentity: typeof registerIdentity;
  resolveIdentity: typeof resolveIdentity;
  stdout: OutputStream;
  stderr: OutputStream;
}

// Parse optional --server flag shared by login and fetch-resource commands.
function parseServerOption(rest: string[]): string | undefined {
  // Enforce strict option parsing so unknown flags or extra positionals fail cleanly.
  const { values } = nodeParseArgs({
    args: rest,
    options: {
      server: { type: 'string' },
    },
    allowPositionals: false,
    strict: true,
  });
  // Reject blank --server overrides before attempting any network call.
  if (values.server !== undefined && values.server.trim().length === 0) {
    throw new Error('Option "--server" requires a non-empty URL.');
  }
  return values.server;
}

// Parse and validate CLI arguments into a command object.
export function parseArgs(argv: string[]): ParsedCommand {
  // Show usage when invoked without a subcommand.
  if (argv.length === 0) {
    return { command: 'help' };
  }

  const [cmd, ...rest] = argv;

  // Handle help flags and reject unexpected extra arguments.
  if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
    nodeParseArgs({ args: rest, options: {}, allowPositionals: false, strict: true });
    return { command: 'help' };
  }

  // Handle info command and reject unexpected extra arguments.
  if (cmd === 'info') {
    nodeParseArgs({ args: rest, options: {}, allowPositionals: false, strict: true });
    return { command: 'info' };
  }

  // Parse optional --server override for login and fetch-resource commands.
  if (cmd === 'login' || cmd === 'fetch-resource') {
    return {
      command: cmd,
      serverUrl: parseServerOption(rest),
    };
  }

  // Parse --metadata and --force flags for the register command.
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

// Merge partial test overrides with real module implementations.
function resolveDeps(deps: Partial<CliDeps> = {}): CliDeps {
  return {
    config: deps.config ?? getConfig(),
    generateKeypair: deps.generateKeypair ?? generateKeypair,
    saveKeyfile: deps.saveKeyfile ?? saveKeyfile,
    loadKeyfile: deps.loadKeyfile ?? loadKeyfile,
    saveSession: deps.saveSession ?? saveSession,
    loadSession: deps.loadSession ?? loadSession,
    authenticateWallet: deps.authenticateWallet ?? authenticateWallet,
    fetchProtectedResource: deps.fetchProtectedResource ?? fetchProtectedResource,
    readDeploymentAddress: deps.readDeploymentAddress ?? readDeploymentAddress,
    createClients: deps.createClients ?? createClients,
    ensureGasBalance: deps.ensureGasBalance ?? ensureGasBalance,
    registerIdentity: deps.registerIdentity ?? registerIdentity,
    resolveIdentity: deps.resolveIdentity ?? resolveIdentity,
    stdout: deps.stdout ?? process.stdout,
    stderr: deps.stderr ?? process.stderr,
  };
}

// Generate a keypair, save the local keyfile, fund gas, and register the DID on-chain.
async function handleRegister(
  parsed: Extract<ParsedCommand, { command: 'register' }>,
  d: CliDeps
): Promise<void> {
  // Generate a new keypair and save it first so existing files abort before touching RPC.
  const keypair = d.generateKeypair();
  const saved = d.saveKeyfile(d.config.keyfilePath, keypair, { force: parsed.force });

  // Load the deployed contract address and construct RPC clients.
  const contractAddress = d.readDeploymentAddress(d.config.deploymentFile);
  const { publicClient, walletClient } = d.createClients({
    rpcUrl: d.config.rpcUrl,
    privateKey: keypair.privateKey,
  });
  if (!walletClient) {
    throw new Error('Failed to initialize wallet client for registration.');
  }

  // Ensure the new address has gas on Anvil, then submit and confirm registration.
  await d.ensureGasBalance({ publicClient, address: keypair.address });
  const reg = await d.registerIdentity({
    publicClient,
    walletClient,
    contractAddress,
    did: keypair.did,
    signer: keypair.address,
    metadata: parsed.metadata,
  });

  // Update the keyfile with on-chain receipt metadata once confirmed.
  d.saveKeyfile(
    d.config.keyfilePath,
    { ...saved, contractAddress, txHash: reg.txHash, metadata: parsed.metadata },
    { force: true }
  );

  // Print registration summary without exposing privateKey.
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

// Load the local keyfile and print wallet details alongside live on-chain status.
async function handleInfo(d: CliDeps): Promise<void> {
  // Read local keyfile metadata first (excluding privateKey from output).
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

  // Query on-chain IdentityRegistry state when deployment metadata and RPC are reachable.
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

// Request a challenge, sign it with the local private key, verify on server, and store the JWT.
async function handleLogin(
  parsed: Extract<ParsedCommand, { command: 'login' }>,
  d: CliDeps
): Promise<void> {
  // Load the registered local keyfile and resolve the target auth server URL.
  const wallet = d.loadKeyfile(d.config.keyfilePath);
  const authServerUrl = parsed.serverUrl || d.config.authServerUrl;

  // Run the challenge-response authentication exchange against the auth server.
  const authResult = await d.authenticateWallet({
    authServerUrl,
    did: wallet.did,
    privateKey: wallet.privateKey,
  });

  // Persist the returned session JWT to its dedicated 0600 session file.
  d.saveSession(d.config.sessionPath, {
    token: authResult.token,
    did: authResult.did,
    authServerUrl,
    ...(authResult.expiresIn !== undefined ? { expiresIn: authResult.expiresIn } : {}),
  });

  // Print login summary without exposing privateKey or the raw JWT.
  const lines = [
    'Login successful.',
    `  DID:              ${authResult.did}`,
    `  Auth Server:      ${authServerUrl}`,
    `  Session File:     ${d.config.sessionPath}`,
  ];
  if (authResult.expiresIn !== undefined) {
    lines.push(`  Expires In:       ${authResult.expiresIn}s`);
  }
  d.stdout.write(`${lines.join('\n')}\n`);
}

// Load the stored session JWT and request GET /api/protected-resource from the server.
async function handleFetchResource(
  parsed: Extract<ParsedCommand, { command: 'fetch-resource' }>,
  d: CliDeps
): Promise<void> {
  // Read the persisted session JWT and prefer explicit --server over the stored URL.
  const session = d.loadSession(d.config.sessionPath);
  const authServerUrl = parsed.serverUrl || session.authServerUrl || d.config.authServerUrl;

  // Query the protected endpoint with the stored Bearer JWT.
  const resource = await d.fetchProtectedResource({
    authServerUrl,
    token: session.token,
  });

  // Display the authenticated DID and returned resource payload without printing the raw JWT.
  const lines = [
    'Protected resource accessed.',
    `  Authenticated DID: ${resource.did}`,
    `  Auth Server:       ${authServerUrl}`,
  ];
  if (resource.resource) {
    lines.push(`  Resource:          ${resource.resource}`);
  }
  if (resource.message) {
    lines.push(`  Message:           ${resource.message}`);
  }
  if (resource.data !== undefined) {
    lines.push(`  Data:              ${JSON.stringify(resource.data)}`);
  }
  if (resource.timestamp) {
    lines.push(`  Timestamp:         ${resource.timestamp}`);
  }
  d.stdout.write(`${lines.join('\n')}\n`);
}

// Dispatch a CLI command from argv and return the process exit code (0 or 1).
export async function runCliCommand(
  argv: string[],
  deps: Partial<CliDeps> = {}
): Promise<number> {
  const d = resolveDeps(deps);

  // Parse arguments and route to the requested subcommand.
  try {
    const parsed = parseArgs(argv);
    if (parsed.command === 'help') {
      d.stdout.write(`${HELP_TEXT}\n`);
    } else if (parsed.command === 'register') {
      await handleRegister(parsed, d);
    } else if (parsed.command === 'login') {
      await handleLogin(parsed, d);
    } else if (parsed.command === 'fetch-resource') {
      await handleFetchResource(parsed, d);
    } else if (parsed.command === 'info') {
      await handleInfo(d);
    }
    return 0;
  } catch (err) {
    d.stderr.write(`Error: ${(err as Error).message}\n`);
    return 1;
  }
}

// Execute CLI entrypoint only when run directly as a script.
if (require.main === module) {
  runCliCommand(process.argv.slice(2))
    .then((code) => process.exit(code))
    .catch((err) => {
      console.error(`Fatal error: ${(err as Error).message}`);
      process.exit(1);
    });
}
