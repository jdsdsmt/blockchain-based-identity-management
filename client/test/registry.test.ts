// Unit tests for deployment.json parsing, Anvil gas funding, and IdentityRegistry calls
// using mocked viem clients and temporary fixture files.
import { afterEach, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { type Address, type Hex, parseEther, toHex } from 'viem';

import {
  type OnChainIdentity,
  ensureGasBalance,
  readDeploymentAddress,
  registerIdentity,
  resolveIdentity,
} from '../src/registry';

const SAMPLE_CONTRACT = '0x5fbdb2315678afecb367f032d93f642f64180aa3' as Address;
const SAMPLE_SIGNER = '0x70997970c51812dc3a010c7d01b50e0d17dc79c8' as Address;
const SAMPLE_DID = `did:zero:${SAMPLE_SIGNER}`;
const SAMPLE_TX_HASH = ('0x' + 'ab'.repeat(32)) as Hex;

describe('registry module', () => {
  let tmpDir: string;

  // Create an isolated temporary directory for deployment.json fixtures.
  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wallet-registry-test-'));
  });

  // Remove temporary fixture files after each test case.
  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  describe('readDeploymentAddress', () => {
    it('extracts a valid contractAddress from deployment.json', () => {
      // Write a valid deployment.json fixture and verify the returned address.
      const file = path.join(tmpDir, 'deployment.json');
      fs.writeFileSync(
        file,
        JSON.stringify({ contract: 'IdentityRegistry', contractAddress: SAMPLE_CONTRACT }),
        'utf8'
      );

      assert.equal(readDeploymentAddress(file), SAMPLE_CONTRACT);
    });

    it('throws a descriptive error when deployment.json is missing', () => {
      // Expect a descriptive error when the deployment path does not exist.
      assert.throws(
        () => readDeploymentAddress(path.join(tmpDir, 'missing.json')),
        /not found/i
      );
    });

    it('throws a descriptive error when deployment.json is invalid JSON', () => {
      // Write malformed JSON and verify readDeploymentAddress rejects it.
      const bad = path.join(tmpDir, 'bad.json');
      fs.writeFileSync(bad, '{broken', 'utf8');
      assert.throws(() => readDeploymentAddress(bad), /invalid json/i);
    });

    it('throws a descriptive error when contractAddress is missing or invalid', () => {
      // Test missing contractAddress field.
      const noAddr = path.join(tmpDir, 'no-addr.json');
      fs.writeFileSync(noAddr, JSON.stringify({ contract: 'IdentityRegistry' }), 'utf8');
      assert.throws(() => readDeploymentAddress(noAddr), /contractAddress/i);

      // Test malformed contractAddress value.
      const badAddr = path.join(tmpDir, 'bad-addr.json');
      fs.writeFileSync(badAddr, JSON.stringify({ contractAddress: '0x1234' }), 'utf8');
      assert.throws(() => readDeploymentAddress(badAddr), /contractAddress/i);
    });
  });

  describe('ensureGasBalance', () => {
    it('does not call anvil_setBalance when balance is greater than zero', async () => {
      // Mock a funded account and verify no RPC funding request is issued.
      const rpcCalls: unknown[] = [];
      const result = await ensureGasBalance({
        publicClient: {
          getBalance: async () => parseEther('0.5'),
          request: async (payload) => rpcCalls.push(payload),
        },
        address: SAMPLE_SIGNER,
      });

      assert.equal(result.funded, false);
      assert.equal(rpcCalls.length, 0);
    });

    it('calls anvil_setBalance when balance is zero', async () => {
      // Mock a zero-balance account and capture the anvil_setBalance RPC call.
      const rpcCalls: unknown[] = [];
      const targetAmount = parseEther('1');
      const result = await ensureGasBalance({
        publicClient: {
          getBalance: async () => 0n,
          request: async (payload) => {
            rpcCalls.push(payload);
            return null;
          },
        },
        address: SAMPLE_SIGNER,
        amountWei: targetAmount,
      });

      assert.equal(result.funded, true);
      assert.deepEqual(rpcCalls, [
        {
          method: 'anvil_setBalance',
          params: [SAMPLE_SIGNER, toHex(targetAmount)],
        },
      ]);
    });
  });

  describe('registerIdentity', () => {
    it('submits register tx, waits for receipt, and confirms resolve + isAuthorizedSigner', async () => {
      // Track contract write and confirmation read calls.
      const writeCalls: unknown[] = [];
      const readCalls: unknown[] = [];
      const expectedIdentity: OnChainIdentity = {
        owner: SAMPLE_SIGNER,
        signer: SAMPLE_SIGNER,
        metadata: 'CLI Wallet',
        active: true,
        created: 1700000000n,
        updated: 1700000000n,
      };

      // Execute registration against mocked public and wallet clients.
      const res = await registerIdentity({
        walletClient: {
          writeContract: async (args) => {
            writeCalls.push(args);
            return SAMPLE_TX_HASH;
          },
        },
        publicClient: {
          waitForTransactionReceipt: async ({ hash }) => {
            assert.equal(hash, SAMPLE_TX_HASH);
            return { transactionHash: hash, status: 'success', blockNumber: 42n };
          },
          readContract: async (args) => {
            readCalls.push(args);
            return args.functionName === 'resolve' ? expectedIdentity : true;
          },
        },
        contractAddress: SAMPLE_CONTRACT,
        did: SAMPLE_DID,
        signer: SAMPLE_SIGNER,
        metadata: 'CLI Wallet',
      });

      // Verify transaction submission, receipt metadata, and confirmation reads.
      assert.equal(writeCalls.length, 1);
      assert.equal(readCalls.length, 2);
      assert.equal(res.txHash, SAMPLE_TX_HASH);
      assert.equal(res.blockNumber, 42n);
      assert.equal(res.authorized, true);
      assert.deepEqual(res.identity, expectedIdentity);
    });

    it('rejects when transaction receipt status is not success', async () => {
      // Simulate a reverted receipt and ensure registerIdentity rejects before reading state.
      await assert.rejects(
        () =>
          registerIdentity({
            walletClient: { writeContract: async () => SAMPLE_TX_HASH },
            publicClient: {
              waitForTransactionReceipt: async () => ({
                transactionHash: SAMPLE_TX_HASH,
                status: 'reverted',
                blockNumber: 42n,
              }),
              readContract: async () => {
                throw new Error('Should not be called');
              },
            },
            contractAddress: SAMPLE_CONTRACT,
            did: SAMPLE_DID,
            signer: SAMPLE_SIGNER,
            metadata: '',
          }),
        /reverted|failed/i
      );
    });

    it('rejects if on-chain confirmation shows DID inactive or signer unauthorized', async () => {
      // Simulate an inactive/unauthorized state after a mined transaction.
      await assert.rejects(
        () =>
          registerIdentity({
            walletClient: { writeContract: async () => SAMPLE_TX_HASH },
            publicClient: {
              waitForTransactionReceipt: async () => ({
                transactionHash: SAMPLE_TX_HASH,
                status: 'success',
                blockNumber: 42n,
              }),
              readContract: async ({ functionName }) =>
                functionName === 'resolve'
                  ? {
                      owner: SAMPLE_SIGNER,
                      signer: SAMPLE_SIGNER,
                      metadata: '',
                      active: false,
                      created: 0n,
                      updated: 0n,
                    }
                  : false,
            },
            contractAddress: SAMPLE_CONTRACT,
            did: SAMPLE_DID,
            signer: SAMPLE_SIGNER,
            metadata: '',
          }),
        /confirm/i
      );
    });

    it('surfaces AlreadyRegistered errors clearly', async () => {
      // Simulate an AlreadyRegistered revert from IdentityRegistry.
      await assert.rejects(
        () =>
          registerIdentity({
            walletClient: {
              writeContract: async () => {
                throw new Error('ContractFunctionExecutionError: AlreadyRegistered()');
              },
            },
            publicClient: {
              waitForTransactionReceipt: async () => ({
                transactionHash: SAMPLE_TX_HASH,
                status: 'success',
                blockNumber: 1n,
              }),
              readContract: async () => ({}),
            },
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
      // Mock resolve() and assert arguments and returned struct.
      const expected: OnChainIdentity = {
        owner: SAMPLE_SIGNER,
        signer: SAMPLE_SIGNER,
        metadata: 'test',
        active: true,
        created: 1n,
        updated: 1n,
      };

      const identity = await resolveIdentity({
        publicClient: {
          readContract: async (args) => {
            assert.equal(args.address, SAMPLE_CONTRACT);
            assert.equal(args.functionName, 'resolve');
            assert.deepEqual(args.args, [SAMPLE_DID]);
            return expected;
          },
        },
        contractAddress: SAMPLE_CONTRACT,
        did: SAMPLE_DID,
      });

      assert.deepEqual(identity, expected);
    });
  });
});
