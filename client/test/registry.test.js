const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { parseEther, toHex } = require('viem');

const {
  readDeploymentAddress,
  ensureGasBalance,
  registerIdentity,
  resolveIdentity,
} = require('../src/registry');

const SAMPLE_CONTRACT = '0x5fbdb2315678afecb367f032d93f642f64180aa3';
const SAMPLE_SIGNER = '0x70997970c51812dc3a010c7d01b50e0d17dc79c8';
const SAMPLE_DID = `did:zero:${SAMPLE_SIGNER}`;
const SAMPLE_TX_HASH = '0x' + 'ab'.repeat(32);

describe('registry module', () => {
  let tmpDir;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wallet-registry-test-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  describe('readDeploymentAddress', () => {
    it('extracts a valid contractAddress from deployment.json', () => {
      const file = path.join(tmpDir, 'deployment.json');
      fs.writeFileSync(
        file,
        JSON.stringify({ contract: 'IdentityRegistry', contractAddress: SAMPLE_CONTRACT }),
        'utf8'
      );

      assert.equal(readDeploymentAddress(file), SAMPLE_CONTRACT);
    });

    it('throws a descriptive error when deployment.json is missing', () => {
      const missing = path.join(tmpDir, 'missing.json');
      assert.throws(() => readDeploymentAddress(missing), /not found|missing/i);
    });

    it('throws a descriptive error when deployment.json is invalid JSON', () => {
      const bad = path.join(tmpDir, 'bad.json');
      fs.writeFileSync(bad, '{broken', 'utf8');
      assert.throws(() => readDeploymentAddress(bad), /invalid|parse/i);
    });

    it('throws a descriptive error when contractAddress is missing or invalid', () => {
      const noAddr = path.join(tmpDir, 'no-addr.json');
      fs.writeFileSync(noAddr, JSON.stringify({ contract: 'IdentityRegistry' }), 'utf8');
      assert.throws(() => readDeploymentAddress(noAddr), /contractAddress/i);

      const badAddr = path.join(tmpDir, 'bad-addr.json');
      fs.writeFileSync(badAddr, JSON.stringify({ contractAddress: '0x1234' }), 'utf8');
      assert.throws(() => readDeploymentAddress(badAddr), /contractAddress|invalid/i);
    });
  });

  describe('ensureGasBalance', () => {
    it('does not call anvil_setBalance when balance is greater than zero', async () => {
      const rpcCalls = [];
      const publicClient = {
        getBalance: async () => parseEther('0.5'),
        request: async (payload) => {
          rpcCalls.push(payload);
        },
      };

      const result = await ensureGasBalance({ publicClient, address: SAMPLE_SIGNER });
      assert.equal(result.funded, false);
      assert.equal(rpcCalls.length, 0);
    });

    it('calls anvil_setBalance when balance is zero', async () => {
      const rpcCalls = [];
      const publicClient = {
        getBalance: async () => 0n,
        request: async (payload) => {
          rpcCalls.push(payload);
          return null;
        },
      };

      const targetAmount = parseEther('1');
      const result = await ensureGasBalance({
        publicClient,
        address: SAMPLE_SIGNER,
        amountWei: targetAmount,
      });

      assert.equal(result.funded, true);
      assert.equal(rpcCalls.length, 1);
      assert.deepEqual(rpcCalls[0], {
        method: 'anvil_setBalance',
        params: [SAMPLE_SIGNER, toHex(targetAmount)],
      });
    });
  });

  describe('registerIdentity', () => {
    it('submits register tx, waits for receipt, and confirms resolve + isAuthorizedSigner', async () => {
      const writeCalls = [];
      const readCalls = [];

      const walletClient = {
        writeContract: async (args) => {
          writeCalls.push(args);
          return SAMPLE_TX_HASH;
        },
      };

      const expectedIdentity = {
        owner: SAMPLE_SIGNER,
        signer: SAMPLE_SIGNER,
        metadata: 'CLI Wallet',
        active: true,
        created: 1700000000n,
        updated: 1700000000n,
      };

      const publicClient = {
        waitForTransactionReceipt: async ({ hash }) => {
          assert.equal(hash, SAMPLE_TX_HASH);
          return { transactionHash: hash, status: 'success', blockNumber: 42n };
        },
        readContract: async (args) => {
          readCalls.push(args);
          if (args.functionName === 'resolve') {
            return expectedIdentity;
          }
          if (args.functionName === 'isAuthorizedSigner') {
            return true;
          }
          throw new Error(`Unexpected readContract call: ${args.functionName}`);
        },
      };

      const res = await registerIdentity({
        publicClient,
        walletClient,
        contractAddress: SAMPLE_CONTRACT,
        did: SAMPLE_DID,
        signer: SAMPLE_SIGNER,
        metadata: 'CLI Wallet',
      });

      assert.equal(writeCalls.length, 1);
      assert.equal(writeCalls[0].address, SAMPLE_CONTRACT);
      assert.equal(writeCalls[0].functionName, 'register');
      assert.deepEqual(writeCalls[0].args, [SAMPLE_DID, SAMPLE_SIGNER, 'CLI Wallet']);

      assert.equal(readCalls.length, 2);
      assert.equal(res.txHash, SAMPLE_TX_HASH);
      assert.equal(res.blockNumber, 42n);
      assert.equal(res.authorized, true);
      assert.deepEqual(res.identity, expectedIdentity);
    });

    it('rejects when transaction receipt status is not success', async () => {
      const walletClient = {
        writeContract: async () => SAMPLE_TX_HASH,
      };
      const publicClient = {
        waitForTransactionReceipt: async () => ({
          transactionHash: SAMPLE_TX_HASH,
          status: 'reverted',
          blockNumber: 42n,
        }),
        readContract: async () => {
          throw new Error('Should not be called');
        },
      };

      await assert.rejects(
        () =>
          registerIdentity({
            publicClient,
            walletClient,
            contractAddress: SAMPLE_CONTRACT,
            did: SAMPLE_DID,
            signer: SAMPLE_SIGNER,
            metadata: '',
          }),
        /reverted|failed/i
      );
    });

    it('rejects if on-chain confirmation shows DID inactive or signer unauthorized', async () => {
      const walletClient = {
        writeContract: async () => SAMPLE_TX_HASH,
      };
      const publicClient = {
        waitForTransactionReceipt: async () => ({
          transactionHash: SAMPLE_TX_HASH,
          status: 'success',
          blockNumber: 42n,
        }),
        readContract: async ({ functionName }) => {
          if (functionName === 'resolve') {
            return {
              owner: SAMPLE_SIGNER,
              signer: SAMPLE_SIGNER,
              metadata: '',
              active: false,
              created: 0n,
              updated: 0n,
            };
          }
          return false;
        },
      };

      await assert.rejects(
        () =>
          registerIdentity({
            publicClient,
            walletClient,
            contractAddress: SAMPLE_CONTRACT,
            did: SAMPLE_DID,
            signer: SAMPLE_SIGNER,
            metadata: '',
          }),
        /confirm/i
      );
    });

    it('surfaces AlreadyRegistered errors clearly', async () => {
      const walletClient = {
        writeContract: async () => {
          throw new Error('ContractFunctionExecutionError: AlreadyRegistered()');
        },
      };
      const publicClient = {
        waitForTransactionReceipt: async () => ({}),
        readContract: async () => ({}),
      };

      await assert.rejects(
        () =>
          registerIdentity({
            publicClient,
            walletClient,
            contractAddress: SAMPLE_CONTRACT,
            did: SAMPLE_DID,
            signer: SAMPLE_SIGNER,
            metadata: '',
          }),
        /already registered/i
      );
    });
  });

  describe('resolveIdentity', () => {
    it('returns the on-chain Identity struct from resolve(did)', async () => {
      const expected = {
        owner: SAMPLE_SIGNER,
        signer: SAMPLE_SIGNER,
        metadata: 'test',
        active: true,
        created: 1n,
        updated: 1n,
      };
      const publicClient = {
        readContract: async (args) => {
          assert.equal(args.address, SAMPLE_CONTRACT);
          assert.equal(args.functionName, 'resolve');
          assert.deepEqual(args.args, [SAMPLE_DID]);
          return expected;
        },
      };

      const identity = await resolveIdentity({
        publicClient,
        contractAddress: SAMPLE_CONTRACT,
        did: SAMPLE_DID,
      });

      assert.deepEqual(identity, expected);
    });
  });
});
