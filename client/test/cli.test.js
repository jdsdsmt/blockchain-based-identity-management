const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { PassThrough } = require('node:stream');

const { parseArgs, tokenizeLine, runCliCommand, startRepl } = require('../src/index');

const SAMPLE_PRIVATE_KEY = '0x' + '11'.repeat(32);
const SAMPLE_ADDRESS = '0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a';
const SAMPLE_DID = `did:zero:${SAMPLE_ADDRESS}`;
const SAMPLE_CONTRACT = '0x5fbdb2315678afecb367f032d93f642f64180aa3';
const SAMPLE_TX_HASH = '0x' + '22'.repeat(32);

function makeCaptureStream() {
  let buffer = '';
  return {
    stream: {
      write(chunk) {
        buffer += String(chunk);
      },
    },
    read: () => buffer,
  };
}

describe('CLI module', () => {
  describe('parseArgs', () => {
    it('parses register with --metadata and --force', () => {
      assert.deepEqual(
        parseArgs(['register', '--metadata', 'CLI Wallet v1', '--force']),
        { command: 'register', metadata: 'CLI Wallet v1', force: true }
      );
    });

    it('parses register with defaults', () => {
      assert.deepEqual(parseArgs(['register']), {
        command: 'register',
        metadata: '',
        force: false,
      });
    });

    it('parses info and help commands', () => {
      assert.deepEqual(parseArgs(['info']), { command: 'info' });
      assert.deepEqual(parseArgs(['help']), { command: 'help' });
      assert.deepEqual(parseArgs(['--help']), { command: 'help' });
      assert.deepEqual(parseArgs(['-h']), { command: 'help' });
    });

    it('throws on missing --metadata value', () => {
      assert.throws(() => parseArgs(['register', '--metadata']), /metadata/i);
      assert.throws(
        () => parseArgs(['register', '--metadata', '--force']),
        /metadata/i
      );
    });

    it('throws on unknown flags or unknown commands', () => {
      assert.throws(() => parseArgs(['register', '--bogus']), /unknown/i);
      assert.throws(() => parseArgs(['bogus']), /unknown/i);
    });
  });

  describe('tokenizeLine', () => {
    it('splits quoted REPL input into argv tokens', () => {
      assert.deepEqual(
        tokenizeLine('register --metadata "CLI Wallet v1" --force'),
        ['register', '--metadata', 'CLI Wallet v1', '--force']
      );
      assert.deepEqual(tokenizeLine("register --metadata 'Single Quoted'"), [
        'register',
        '--metadata',
        'Single Quoted',
      ]);
    });
  });

  describe('runCliCommand', () => {
    it('register generates keypair, saves keyfile, registers on-chain, updates keyfile with tx metadata, and never prints privateKey', async () => {
      const savedCalls = [];
      const out = makeCaptureStream();
      const err = makeCaptureStream();

      const deps = {
        config: {
          rpcUrl: 'http://localhost:8545',
          deploymentFile: '/app/contracts/deployment.json',
          keyfilePath: '/app/data/wallet.json',
        },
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
        createClients: () => ({ publicClient: {}, walletClient: {} }),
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
            },
          };
        },
        stdout: out.stream,
        stderr: err.stream,
      };

      const code = await runCliCommand(
        ['register', '--metadata', 'My Identity'],
        deps
      );

      assert.equal(code, 0);
      assert.equal(savedCalls.length, 2);
      assert.equal(savedCalls[0].opts.force, false);
      assert.equal(savedCalls[0].data.did, SAMPLE_DID);

      assert.equal(savedCalls[1].opts.force, true);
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
      let rpcTouched = false;
      const out = makeCaptureStream();
      const err = makeCaptureStream();

      const deps = {
        config: {
          rpcUrl: 'http://localhost:8545',
          deploymentFile: '/app/contracts/deployment.json',
          keyfilePath: '/app/data/wallet.json',
        },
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
          return { publicClient: {}, walletClient: {} };
        },
        ensureGasBalance: async () => {
          rpcTouched = true;
        },
        registerIdentity: async () => {
          rpcTouched = true;
        },
        stdout: out.stream,
        stderr: err.stream,
      };

      const code = await runCliCommand(['register'], deps);

      assert.equal(code, 1);
      assert.equal(rpcTouched, false);
      assert.match(err.read(), /already exists/i);
    });

    it('info reads keyfile and prints DID, address, and on-chain status without leaking privateKey', async () => {
      const out = makeCaptureStream();
      const err = makeCaptureStream();

      const deps = {
        config: {
          rpcUrl: 'http://localhost:8545',
          deploymentFile: '/app/contracts/deployment.json',
          keyfilePath: '/app/data/wallet.json',
        },
        loadKeyfile: () => ({
          did: SAMPLE_DID,
          address: SAMPLE_ADDRESS,
          privateKey: SAMPLE_PRIVATE_KEY,
          createdAt: '2026-11-30T00:00:00.000Z',
          txHash: SAMPLE_TX_HASH,
          contractAddress: SAMPLE_CONTRACT,
        }),
        readDeploymentAddress: () => SAMPLE_CONTRACT,
        createClients: () => ({ publicClient: {} }),
        resolveIdentity: async () => ({
          owner: SAMPLE_ADDRESS,
          signer: SAMPLE_ADDRESS,
          metadata: 'CLI Wallet v1',
          active: true,
        }),
        stdout: out.stream,
        stderr: err.stream,
      };

      const code = await runCliCommand(['info'], deps);

      assert.equal(code, 0);
      const output = out.read();
      assert.match(output, new RegExp(SAMPLE_DID));
      assert.match(output, new RegExp(SAMPLE_ADDRESS));
      assert.match(output, /active/i);
      assert.equal(output.includes(SAMPLE_PRIVATE_KEY), false);
      assert.equal(err.read().includes(SAMPLE_PRIVATE_KEY), false);
    });
  });

  describe('startRepl', () => {
    it('dispatches interactive commands and shuts down on exit', async () => {
      const input = new PassThrough();
      const out = makeCaptureStream();
      const err = makeCaptureStream();
      let exitCode = null;

      const replPromise = startRepl(
        {
          input,
          output: out.stream,
          stderr: err.stream,
          onExit: (code) => {
            exitCode = code;
          },
        },
        {
          config: {
            rpcUrl: 'http://localhost:8545',
            deploymentFile: '/app/contracts/deployment.json',
            keyfilePath: '/app/data/wallet.json',
          },
          stdout: out.stream,
          stderr: err.stream,
        }
      );

      input.write('help\n');
      input.write('exit\n');
      input.end();

      await replPromise;
      assert.equal(exitCode, 0);
      assert.match(out.read(), /Client Wallet initialized/);
      assert.match(out.read(), /register/i);
    });
  });
});
