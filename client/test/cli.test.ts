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
  authServerUrl: 'http://localhost:3000',
  sessionPath: '/app/data/session.json',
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

    it('parses login with default and --server override', () => {
      // Verify login parses both default and explicit --server URL options.
      assert.deepEqual(parseArgs(['login']), {
        command: 'login',
        serverUrl: undefined,
      });
      assert.deepEqual(parseArgs(['login', '--server', 'http://localhost:3000']), {
        command: 'login',
        serverUrl: 'http://localhost:3000',
      });
    });

    it('parses fetch-resource with default and --server override', () => {
      // Verify fetch-resource parses both default and explicit --server URL options.
      assert.deepEqual(parseArgs(['fetch-resource']), {
        command: 'fetch-resource',
        serverUrl: undefined,
      });
      assert.deepEqual(parseArgs(['fetch-resource', '--server', 'http://127.0.0.1:3000']), {
        command: 'fetch-resource',
        serverUrl: 'http://127.0.0.1:3000',
      });
    });

    it('throws on missing --metadata or --server value', () => {
      // Ensure missing or ambiguous option arguments throw.
      assert.throws(() => parseArgs(['register', '--metadata']), /metadata/i);
      assert.throws(() => parseArgs(['register', '--metadata', '--force']), /metadata/i);
      assert.throws(() => parseArgs(['login', '--server']), /server/i);
      assert.throws(() => parseArgs(['fetch-resource', '--server']), /server/i);
      assert.throws(() => parseArgs(['fetch-resource', '--server', '   ']), /server/i);
    });

    it('throws on unknown flags or unknown commands', () => {
      // Ensure invalid flags and unknown subcommands are rejected.
      assert.throws(() => parseArgs(['register', '--bogus']), /unknown option/i);
      assert.throws(() => parseArgs(['login', '--bogus']), /unknown option/i);
      assert.throws(() => parseArgs(['login', 'extra']), /unexpected/i);
      assert.throws(() => parseArgs(['fetch-resource', '--bogus']), /unknown option/i);
      assert.throws(() => parseArgs(['fetch-resource', 'extra']), /unexpected/i);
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
      assert.match(out.read(), /\blogin\b/);
      assert.match(out.read(), /\bfetch-resource\b/);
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

    it('login authenticates local DID, saves session JWT, and never prints privateKey or raw token', async () => {
      // Capture saved session payloads and terminal output during mocked login.
      const savedSessions: Array<{ filePath: string; data: Record<string, unknown> }> = [];
      const out = makeCaptureStream();
      const err = makeCaptureStream();
      const sampleToken = 'eyJhbGciOiJIUzI1NiJ9.payload.signature';

      // Execute login against mocked keyfile, auth flow, and session store.
      const code = await runCliCommand(['login'], {
        config: TEST_CONFIG,
        loadKeyfile: () => ({
          did: SAMPLE_DID,
          address: SAMPLE_ADDRESS,
          privateKey: SAMPLE_PRIVATE_KEY,
          createdAt: '2026-11-30T00:00:00.000Z',
        }),
        authenticateWallet: async ({ authServerUrl, did, privateKey }) => {
          assert.equal(authServerUrl, TEST_CONFIG.authServerUrl);
          assert.equal(did, SAMPLE_DID);
          assert.equal(privateKey, SAMPLE_PRIVATE_KEY);
          return {
            token: sampleToken,
            did,
            nonce: 'ab'.repeat(32),
            domain: 'auth-server',
            issuedAt: '2026-12-02T20:00:00.000Z',
            expiresIn: 900,
          };
        },
        saveSession: (filePath, data) => {
          savedSessions.push({ filePath, data: { ...data } });
          return { ...data, storedAt: '2026-12-02T20:00:01.000Z' };
        },
        stdout: out.stream,
        stderr: err.stream,
      });

      // Verify saved session contents and redacted terminal output.
      assert.equal(code, 0);
      assert.equal(savedSessions.length, 1);
      assert.equal(savedSessions[0].filePath, TEST_CONFIG.sessionPath);
      assert.equal(savedSessions[0].data.token, sampleToken);
      assert.equal(savedSessions[0].data.did, SAMPLE_DID);
      assert.equal(savedSessions[0].data.authServerUrl, TEST_CONFIG.authServerUrl);
      assert.equal(savedSessions[0].data.expiresIn, 900);

      const output = out.read();
      assert.match(output, new RegExp(SAMPLE_DID));
      assert.match(output, new RegExp(TEST_CONFIG.sessionPath));
      assert.equal(output.includes(SAMPLE_PRIVATE_KEY), false);
      assert.equal(output.includes(sampleToken), false);
      assert.equal(err.read(), '');
    });

    it('login honors --server override', async () => {
      // Capture saved session metadata when --server overrides config.authServerUrl.
      const savedSessions: Array<{ filePath: string; data: Record<string, unknown> }> = [];
      const out = makeCaptureStream();
      const err = makeCaptureStream();

      const code = await runCliCommand(['login', '--server', 'http://127.0.0.1:3000'], {
        config: TEST_CONFIG,
        loadKeyfile: () => ({
          did: SAMPLE_DID,
          address: SAMPLE_ADDRESS,
          privateKey: SAMPLE_PRIVATE_KEY,
          createdAt: '2026-11-30T00:00:00.000Z',
        }),
        authenticateWallet: async ({ authServerUrl }) => {
          assert.equal(authServerUrl, 'http://127.0.0.1:3000');
          return {
            token: 'jwt.override.token',
            did: SAMPLE_DID,
            nonce: 'ab'.repeat(32),
            domain: 'auth-server',
            issuedAt: '2026-12-02T20:00:00.000Z',
          };
        },
        saveSession: (filePath, data) => {
          savedSessions.push({ filePath, data: { ...data } });
          return { ...data, storedAt: '2026-12-02T20:00:01.000Z' };
        },
        stdout: out.stream,
        stderr: err.stream,
      });

      // Confirm the override URL was passed through and stored in the session file.
      assert.equal(code, 0);
      assert.equal(savedSessions[0].data.authServerUrl, 'http://127.0.0.1:3000');
    });

    it('login aborts without calling auth server when keyfile is missing', async () => {
      // Track whether authentication or session saving runs after loadKeyfile fails.
      let authCalled = false;
      let sessionSaved = false;
      const out = makeCaptureStream();
      const err = makeCaptureStream();

      const code = await runCliCommand(['login'], {
        config: TEST_CONFIG,
        loadKeyfile: () => {
          throw new Error('Keyfile not found at /app/data/wallet.json. Run "wallet register" first.');
        },
        authenticateWallet: async () => {
          authCalled = true;
          throw new Error('Should not be called');
        },
        saveSession: () => {
          sessionSaved = true;
          throw new Error('Should not be called');
        },
        stdout: out.stream,
        stderr: err.stream,
      });

      // Confirm non-zero exit and zero network or session-write side effects.
      assert.equal(code, 1);
      assert.equal(authCalled, false);
      assert.equal(sessionSaved, false);
      assert.match(err.read(), /not found/i);
    });

    it('login exits 1 and does not save session when authentication fails', async () => {
      // Ensure failed /auth/verify responses leave any prior session untouched.
      let sessionSaved = false;
      const out = makeCaptureStream();
      const err = makeCaptureStream();

      const code = await runCliCommand(['login'], {
        config: TEST_CONFIG,
        loadKeyfile: () => ({
          did: SAMPLE_DID,
          address: SAMPLE_ADDRESS,
          privateKey: SAMPLE_PRIVATE_KEY,
          createdAt: '2026-11-30T00:00:00.000Z',
        }),
        authenticateWallet: async () => {
          throw new Error('HTTP 401 from http://localhost:3000/auth/verify: Invalid signature');
        },
        saveSession: () => {
          sessionSaved = true;
          throw new Error('Should not be called');
        },
        stdout: out.stream,
        stderr: err.stream,
      });

      // Confirm non-zero exit and surfaced 401 reason on stderr.
      assert.equal(code, 1);
      assert.equal(sessionSaved, false);
      assert.match(err.read(), /401.*Invalid signature/);
    });

    it('fetch-resource loads session JWT, fetches protected endpoint, prints did and data, and never prints raw token', async () => {
      // Capture terminal output during mocked protected resource fetch.
      const out = makeCaptureStream();
      const err = makeCaptureStream();
      const sampleToken = 'eyJhbGciOiJIUzI1NiJ9.payload.signature';

      // Execute fetch-resource against mocked session storage and API client.
      const code = await runCliCommand(['fetch-resource'], {
        config: TEST_CONFIG,
        loadSession: (sessionPath) => {
          assert.equal(sessionPath, TEST_CONFIG.sessionPath);
          return {
            token: sampleToken,
            did: SAMPLE_DID,
            authServerUrl: TEST_CONFIG.authServerUrl,
            storedAt: '2026-12-05T16:00:00.000Z',
          };
        },
        fetchProtectedResource: async ({ authServerUrl, token }) => {
          assert.equal(authServerUrl, TEST_CONFIG.authServerUrl);
          assert.equal(token, sampleToken);
          return {
            did: SAMPLE_DID,
            resource: 'sample-protected-resource',
            message: 'Access granted to protected DID resource.',
            data: { classification: 'confidential' },
            timestamp: '2026-12-05T16:01:00.000Z',
          };
        },
        stdout: out.stream,
        stderr: err.stream,
      });

      // Verify printed DID/resource fields and ensure the raw JWT stays redacted.
      assert.equal(code, 0);
      const output = out.read();
      assert.match(output, new RegExp(SAMPLE_DID));
      assert.match(output, /sample-protected-resource/);
      assert.match(output, /confidential/);
      assert.equal(output.includes(sampleToken), false);
      assert.equal(err.read(), '');
    });

    it('fetch-resource honors --server override over stored session authServerUrl', async () => {
      // Verify explicit --server flag takes precedence over the session's stored URL.
      const out = makeCaptureStream();
      const err = makeCaptureStream();

      const code = await runCliCommand(['fetch-resource', '--server', 'http://127.0.0.1:3000'], {
        config: TEST_CONFIG,
        loadSession: () => ({
          token: 'jwt.override.token',
          did: SAMPLE_DID,
          authServerUrl: TEST_CONFIG.authServerUrl,
          storedAt: '2026-12-05T16:00:00.000Z',
        }),
        fetchProtectedResource: async ({ authServerUrl }) => {
          assert.equal(authServerUrl, 'http://127.0.0.1:3000');
          return {
            did: SAMPLE_DID,
            message: 'Access granted.',
          };
        },
        stdout: out.stream,
        stderr: err.stream,
      });

      assert.equal(code, 0);
      assert.match(out.read(), /http:\/\/127\.0\.0\.1:3000/);
    });

    it('fetch-resource aborts without hitting server when session is missing', async () => {
      // Ensure missing session files fail fast before making any network request.
      let fetchCalled = false;
      const out = makeCaptureStream();
      const err = makeCaptureStream();

      const code = await runCliCommand(['fetch-resource'], {
        config: TEST_CONFIG,
        loadSession: () => {
          throw new Error('Session not found at /app/data/session.json. Run "wallet login" first.');
        },
        fetchProtectedResource: async () => {
          fetchCalled = true;
          throw new Error('Should not be called');
        },
        stdout: out.stream,
        stderr: err.stream,
      });

      assert.equal(code, 1);
      assert.equal(fetchCalled, false);
      assert.match(err.read(), /wallet login/i);
    });

    it('fetch-resource exits 1 and surfaces 401 errors on stderr', async () => {
      // Confirm expired or tampered session JWT errors exit 1 and print to stderr.
      const out = makeCaptureStream();
      const err = makeCaptureStream();

      const code = await runCliCommand(['fetch-resource'], {
        config: TEST_CONFIG,
        loadSession: () => ({
          token: 'expired.jwt.token',
          did: SAMPLE_DID,
          authServerUrl: TEST_CONFIG.authServerUrl,
          storedAt: '2026-12-05T16:00:00.000Z',
        }),
        fetchProtectedResource: async () => {
          throw new Error('HTTP 401 from http://localhost:3000/api/protected-resource: Unauthorized.');
        },
        stdout: out.stream,
        stderr: err.stream,
      });

      assert.equal(code, 1);
      assert.match(err.read(), /401.*Unauthorized/);
    });
  });
});
