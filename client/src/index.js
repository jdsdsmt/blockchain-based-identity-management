#!/usr/bin/env node
const readline = require('node:readline');

const { getConfig } = require('./config');
const { generateKeypair, saveKeyfile, loadKeyfile } = require('./keyfile');
const {
  readDeploymentAddress,
  createClients,
  ensureGasBalance,
  registerIdentity,
  resolveIdentity,
} = require('./registry');

const HELP_TEXT = [
  'Usage: wallet <command> [options]',
  '',
  'Commands:',
  '  register [--metadata "<text>"] [--force]   Generate a secp256k1 keypair and register DID on-chain',
  '  info                                       Display local DID, address, and on-chain status',
  '  help                                       Show this help message',
  '  exit                                       Exit interactive wallet mode',
].join('\n');

/**
 * Tokenizes a REPL input line while preserving single- or double-quoted arguments.
 * @param {string} line
 * @returns {string[]}
 */
function tokenizeLine(line) {
  const tokens = [];
  let current = '';
  let quote = null;

  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
    } else {
      current += ch;
    }
  }

  if (quote) {
    throw new Error('Unterminated quote in command input.');
  }
  if (current.length > 0) {
    tokens.push(current);
  }
  return tokens;
}

/**
 * Parses CLI/REPL argument tokens into a validated command descriptor.
 * @param {string[]} argv
 * @returns {{ command: string, metadata?: string, force?: boolean }}
 */
function parseArgs(argv) {
  if (!Array.isArray(argv) || argv.length === 0) {
    return { command: 'help' };
  }

  const [cmd, ...rest] = argv;
  if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
    if (rest.length > 0) {
      throw new Error(`Unknown option for help: ${rest[0]}`);
    }
    return { command: 'help' };
  }

  if (cmd === 'info') {
    if (rest.length > 0) {
      throw new Error(`Unknown option for info: ${rest[0]}`);
    }
    return { command: 'info' };
  }

  if (cmd === 'register') {
    let metadata = '';
    let force = false;

    for (let i = 0; i < rest.length; i += 1) {
      const token = rest[i];
      if (token === '--force') {
        force = true;
      } else if (token === '--metadata') {
        const value = rest[i + 1];
        if (value === undefined || value.startsWith('--')) {
          throw new Error('Missing value for --metadata.');
        }
        metadata = value;
        i += 1;
      } else {
        throw new Error(`Unknown option for register: ${token}`);
      }
    }

    return { command: 'register', metadata, force };
  }

  throw new Error(`Unknown command: ${cmd}. Run "wallet help" for usage.`);
}

/**
 * Resolves injected dependencies against the real wallet modules.
 * @param {object} [deps]
 */
function resolveDeps(deps = {}) {
  return {
    config: deps.config || getConfig(),
    generateKeypair: deps.generateKeypair || generateKeypair,
    saveKeyfile: deps.saveKeyfile || saveKeyfile,
    loadKeyfile: deps.loadKeyfile || loadKeyfile,
    readDeploymentAddress: deps.readDeploymentAddress || readDeploymentAddress,
    createClients: deps.createClients || createClients,
    ensureGasBalance: deps.ensureGasBalance || ensureGasBalance,
    registerIdentity: deps.registerIdentity || registerIdentity,
    resolveIdentity: deps.resolveIdentity || resolveIdentity,
    stdout: deps.stdout || process.stdout,
    stderr: deps.stderr || process.stderr,
  };
}

/**
 * Executes the `register` command flow.
 * @param {{ metadata: string, force: boolean }} parsed
 * @param {ReturnType<typeof resolveDeps>} d
 */
async function handleRegister(parsed, d) {
  const keypair = d.generateKeypair();
  const saved = d.saveKeyfile(d.config.keyfilePath, keypair, {
    force: parsed.force,
  });

  const contractAddress = d.readDeploymentAddress(d.config.deploymentFile);
  const { publicClient, walletClient } = d.createClients({
    rpcUrl: d.config.rpcUrl,
    privateKey: keypair.privateKey,
  });

  await d.ensureGasBalance({
    publicClient,
    address: keypair.address,
  });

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
    {
      ...saved,
      contractAddress,
      txHash: reg.txHash,
      metadata: parsed.metadata,
    },
    { force: true }
  );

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

/**
 * Executes the `info` command flow, printing local wallet details and on-chain status.
 * @param {ReturnType<typeof resolveDeps>} d
 */
async function handleInfo(d) {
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

    const isRegistered =
      identity &&
      identity.owner &&
      identity.owner !== '0x0000000000000000000000000000000000000000';

    lines.push(`Contract:         ${contractAddress}`);
    if (isRegistered) {
      lines.push(`On-Chain Status:  ${identity.active ? 'active' : 'revoked'}`);
      lines.push(`Owner:            ${identity.owner}`);
      lines.push(`Signer:           ${identity.signer}`);
      lines.push(`Metadata:         ${identity.metadata}`);
    } else {
      lines.push('On-Chain Status:  not registered');
    }
  } catch (err) {
    lines.push(`On-Chain Status:  unavailable (${err.message})`);
  }

  d.stdout.write(`${lines.join('\n')}\n`);
}

/**
 * Dispatches a parsed CLI command or argv array and returns an exit code (0 or 1).
 * @param {string[]} argv
 * @param {object} [deps]
 * @returns {Promise<number>}
 */
async function runCliCommand(argv, deps = {}) {
  const d = resolveDeps(deps);
  try {
    const parsed = parseArgs(argv);
    if (parsed.command === 'help') {
      d.stdout.write(`${HELP_TEXT}\n`);
      return 0;
    }
    if (parsed.command === 'register') {
      await handleRegister(parsed, d);
      return 0;
    }
    if (parsed.command === 'info') {
      await handleInfo(d);
      return 0;
    }
    return 0;
  } catch (err) {
    d.stderr.write(`Error: ${err.message}\n`);
    return 1;
  }
}

/**
 * Starts the interactive wallet REPL when invoked with no CLI arguments.
 * @param {{ input?: NodeJS.ReadableStream, output?: NodeJS.WritableStream, stderr?: NodeJS.WritableStream, onExit?: (code: number) => void }} [io]
 * @param {object} [deps]
 * @returns {Promise<void>}
 */
function startRepl(io = {}, deps = {}) {
  const input = io.input || process.stdin;
  const output = io.output || process.stdout;
  const stderr = io.stderr || process.stderr;
  const onExit = io.onExit || ((code) => process.exit(code));
  const mergedDeps = { ...deps, stdout: output, stderr };

  output.write('Client Wallet initialized\n');
  output.write('Type "help" for available commands or "exit" to quit.\n');

  const rl = readline.createInterface({
    input,
    output,
    terminal: Boolean(input.isTTY),
  });

  return new Promise((resolve) => {
    let exited = false;
    const shutdown = () => {
      if (exited) return;
      exited = true;
      output.write('Client Wallet shutting down.\n');
      rl.close();
      onExit(0);
      resolve();
    };

    rl.on('line', async (line) => {
      const trimmed = line.trim();
      if (!trimmed) {
        return;
      }
      if (trimmed.toLowerCase() === 'exit' || trimmed.toLowerCase() === 'quit') {
        shutdown();
        return;
      }

      try {
        const tokens = tokenizeLine(trimmed);
        await runCliCommand(tokens, mergedDeps);
      } catch (err) {
        stderr.write(`Error: ${err.message}\n`);
      }
    });

    rl.on('close', () => {
      if (!exited) {
        exited = true;
        onExit(0);
        resolve();
      }
    });
  });
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.length > 0) {
    const code = await runCliCommand(argv);
    process.exit(code);
  }
  await startRepl();
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`Fatal error: ${err.message}`);
    process.exit(1);
  });
}

module.exports = {
  HELP_TEXT,
  tokenizeLine,
  parseArgs,
  runCliCommand,
  startRepl,
};
