// Unit tests for CLI argument parsing and command execution with dependency injection.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { type Address, type Hex } from 'viem';

import { parseArgs, runCliCommand } from '../src/index';
import { type RegistryPublicClient, type RegistryWalletClient } from '../src/registry';

const SAMPLE_PRIVATE_KEY = ('0x' + '11'.repeat(32)) as Hex;
const SAMPLE_ADDRESS = '0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a' as Address;
const SAMPLE_DID = `did:zero:${SAMPLE_ADDRESS}`;
const SAMPLE_CONTRACT = '0x5fbdb2315678afecb367f032d93f642f64180aa3' as Address;
const SAMPLE_TX_HASH = ('0x' + '22'.repeat(32)) as Hex;

const TEST_CONFIG = {
  rpcUrl: 'http://localhost:8545',
  deploymentFile: '/app/contracts/deployment.json',
  keyfilePath: '/app/data/wallet.json',
};

// Create an in-memory writable stream to capture stdout/stderr output in tests.
function makeCaptureStream() {
  let buffer = '';
  return {
    stream: {
      write(chunk: string) {
        buffer += String(chunk);
      },
    },
    read: () => buffer,
  };
}

describe('CLI module', () => {
  describe('parseArgs', () => {
    it('parses register with --metadata and --force', () => {
      // Verify register command parses both --metadata and --force.
      assert.deepEqual(
        parseArgs(['register', '--metadata', 'CLI Wallet v1', '--force']),
        { command: 'register', metadata: 'CLI Wallet v1', force: true }
      );
    });

    it('parses register with defaults', () => {
      // Verify default option values when no flags are provided.
      assert.deepEqual(parseArgs(['register']), {
        command: 'register',
        metadata: '',
        force: false,
      });
    });

    it('parses info and help commands (including empty argv)', () => {
      // Verify empty argv, info, and all help aliases resolve properly.
      assert.deepEqual(parseArgs([]), { command: 'help' });
      assert.deepEqual(parseArgs(['info']), { command: 'info' });
      assert.deepEqual(parseArgs(['help']), { command: 'help' });
      assert.deepEqual(parseArgs(['--help']), { command: 'help' });
      assert.deepEqual(parseArgs(['-h']), { command: 'help' });
    });

    it('throws on missing --metadata value', () => {
      // Ensure missing or ambiguous --metadata arguments throw.
      assert.throws(() => parseArgs(['register', '--metadata']), /metadata/i);
      assert.throws(() => parseArgs(['register', '--metadata', '--force']), /metadata/i);
    });

    it('throws on unknown flags or unknown commands', () => {
      // Ensure invalid flags and unknown subcommands are rejected.
      assert.throws(() => parseArgs(['register', '--bogus']), /unknown option/i);
      assert.throws(() => parseArgs(['bogus']), /unknown command/i);
    });
  });

  describe('runCliCommand', () => {
    it('prints CLI usage and exits 0 when invoked with no arguments', async () => {
      // Run with empty argv and confirm help text is written to stdout.
      const out = makeCaptureStream();
      const err = makeCaptureStream();

      const code = await runCliCommand([], {
        stdout: out.stream,
        stderr: err.stream,
      });

      assert.equal(code, 0);
      assert.match(out.read(), /Usage: wallet <command>/);
      assert.equal(err.read(), '');
    });

    it('register generates keypair, saves keyfile, registers on-chain, updates keyfile with tx metadata, and never prints privateKey', async () => {
      // Capture keyfile writes and terminal output during mocked registration.
      const savedCalls: Array<{ filePath: string; data: Record<string, unknown>; opts?: { force?: boolean } }> = [];
      const out = makeCaptureStream();
      const err = makeCaptureStream();

      // Execute register with mocked keyfile and registry dependencies.
      const code = await runCliCommand(['register', '--metadata', 'My Identity'], {
        config: TEST_CONFIG,
        generateKeypair: () => ({
          did: SAMPLE_DID,
          address: SAMPLE_ADDRESS,
          privateKey: SAMPLE_PRIVATE_KEY,
        }),
        saveKeyfile: (filePath, data, opts) => {
          savedCalls.push({ filePath, data: { ...data }, opts });
          return { ...data, createdAt: '2026-11-30T00:00:00.000Z' };
        },
        readDeploymentAddress: () => SAMPLE_CONTRACT,
        createClients: () => ({
          publicClient: {} as RegistryPublicClient,
          walletClient: {} as RegistryWalletClient,
        }),
        ensureGasBalance: async () => ({ funded: true, balance: 10n ** 18n }),
        registerIdentity: async ({ did, signer, metadata }) => {
          assert.equal(did, SAMPLE_DID);
          assert.equal(signer, SAMPLE_ADDRESS);
          assert.equal(metadata, 'My Identity');
          return {
            txHash: SAMPLE_TX_HASH,
            blockNumber: 12n,
            authorized: true,
            identity: {
              owner: SAMPLE_ADDRESS,
              signer: SAMPLE_ADDRESS,
              metadata: 'My Identity',
              active: true,
              created: 1n,
              updated: 1n,
            },
          };
        },
        stdout: out.stream,
        stderr: err.stream,
      });

      // Verify initial keyfile write, receipt update write, and redacted terminal output.
      assert.equal(code, 0);
      assert.equal(savedCalls.length, 2);
      assert.equal(savedCalls[0].opts?.force, false);
      assert.equal(savedCalls[0].data.did, SAMPLE_DID);
      assert.equal(savedCalls[1].opts?.force, true);
      assert.equal(savedCalls[1].data.txHash, SAMPLE_TX_HASH);
      assert.equal(savedCalls[1].data.contractAddress, SAMPLE_CONTRACT);

      const output = out.read();
      assert.match(output, new RegExp(SAMPLE_DID));
      assert.match(output, new RegExp(SAMPLE_ADDRESS));
      assert.match(output, new RegExp(SAMPLE_TX_HASH));
      assert.equal(output.includes(SAMPLE_PRIVATE_KEY), false);
      assert.equal(err.read().includes(SAMPLE_PRIVATE_KEY), false);
    });

    it('register aborts before hitting RPC if keyfile already exists without --force', async () => {
      // Track whether any RPC or deployment call occurs after saveKeyfile fails.
      let rpcTouched = false;
      const out = makeCaptureStream();
      const err = makeCaptureStream();

      const code = await runCliCommand(['register'], {
        config: TEST_CONFIG,
        generateKeypair: () => ({
          did: SAMPLE_DID,
          address: SAMPLE_ADDRESS,
          privateKey: SAMPLE_PRIVATE_KEY,
        }),
        saveKeyfile: () => {
          throw new Error('Keyfile already exists at /app/data/wallet.json.');
        },
        readDeploymentAddress: () => {
          rpcTouched = true;
          return SAMPLE_CONTRACT;
        },
        createClients: () => {
          rpcTouched = true;
          return {
            publicClient: {} as RegistryPublicClient,
            walletClient: {} as RegistryWalletClient,
          };
        },
        ensureGasBalance: async () => {
          rpcTouched = true;
          return { funded: false, balance: 1n };
        },
        registerIdentity: async () => {
          rpcTouched = true;
          throw new Error('Should not be called');
        },
        stdout: out.stream,
        stderr: err.stream,
      });

      // Confirm non-zero exit and zero RPC interaction.
      assert.equal(code, 1);
      assert.equal(rpcTouched, false);
      assert.match(err.read(), /already exists/i);
    });

    it('info reads keyfile and prints DID, address, and on-chain status without leaking privateKey', async () => {
      // Execute info against mocked keyfile and resolved on-chain identity.
      const out = makeCaptureStream();
      const err = makeCaptureStream();

      const code = await runCliCommand(['info'], {
        config: TEST_CONFIG,
        loadKeyfile: () => ({
          did: SAMPLE_DID,
          address: SAMPLE_ADDRESS,
          privateKey: SAMPLE_PRIVATE_KEY,
          createdAt: '2026-11-30T00:00:00.000Z',
          txHash: SAMPLE_TX_HASH,
          contractAddress: SAMPLE_CONTRACT,
        }),
        readDeploymentAddress: () => SAMPLE_CONTRACT,
        createClients: () => ({ publicClient: {} as RegistryPublicClient }),
        resolveIdentity: async () => ({
          owner: SAMPLE_ADDRESS,
          signer: SAMPLE_ADDRESS,
          metadata: 'CLI Wallet v1',
          active: true,
          created: 1n,
          updated: 1n,
        }),
        stdout: out.stream,
        stderr: err.stream,
      });

      // Verify printed DID/status fields and absence of privateKey.
      assert.equal(code, 0);
      const output = out.read();
      assert.match(output, new RegExp(SAMPLE_DID));
      assert.match(output, new RegExp(SAMPLE_ADDRESS));
      assert.match(output, /active/i);
      assert.equal(output.includes(SAMPLE_PRIVATE_KEY), false);
      assert.equal(err.read().includes(SAMPLE_PRIVATE_KEY), false);
    });
  });
});
