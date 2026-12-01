// Unit tests for secp256k1 keypair generation and 0600 keyfile persistence.
import { afterEach, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { isAddress } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

import { generateKeypair, loadKeyfile, saveKeyfile } from '../src/keyfile';

describe('keyfile module', () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wallet-keyfile-test-'));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  describe('generateKeypair', () => {
    it('returns a 0x-prefixed 32-byte privateKey, valid EVM address, and lowercase did:zero:<address>', () => {
      const kp = generateKeypair();

      assert.match(kp.privateKey, /^0x[0-9a-f]{64}$/i);
      assert.equal(isAddress(kp.address), true);

      const expectedAddress = privateKeyToAccount(kp.privateKey).address.toLowerCase();
      assert.equal(kp.address.toLowerCase(), expectedAddress);
      assert.equal(kp.did, `did:zero:${expectedAddress}`);
    });

    it('generates distinct keypairs on consecutive calls', () => {
      const first = generateKeypair();
      const second = generateKeypair();

      assert.notEqual(first.privateKey, second.privateKey);
      assert.notEqual(first.address, second.address);
      assert.notEqual(first.did, second.did);
    });
  });

  describe('saveKeyfile and loadKeyfile', () => {
    it('creates parent directories, writes keyfile JSON with createdAt, and sets 0600 permissions on POSIX', () => {
      const targetPath = path.join(tmpDir, 'nested', 'dir', 'wallet.json');
      const kp = generateKeypair();

      const saved = saveKeyfile(targetPath, kp);
      assert.equal(fs.existsSync(targetPath), true);

      const raw = JSON.parse(fs.readFileSync(targetPath, 'utf8'));
      assert.equal(raw.did, kp.did);
      assert.equal(raw.address, kp.address);
      assert.equal(raw.privateKey, kp.privateKey);
      assert.ok(raw.createdAt);
      assert.equal(Number.isNaN(Date.parse(raw.createdAt)), false);
      assert.deepEqual(saved, raw);

      if (process.platform !== 'win32') {
        assert.equal(fs.statSync(targetPath).mode & 0o777, 0o600);
      }
    });

    it('throws and leaves existing keyfile untouched when force is false', () => {
      const targetPath = path.join(tmpDir, 'wallet.json');
      saveKeyfile(targetPath, generateKeypair());
      const originalBytes = fs.readFileSync(targetPath, 'utf8');

      assert.throws(
        () => saveKeyfile(targetPath, generateKeypair(), { force: false }),
        /already exists/i
      );
      assert.equal(fs.readFileSync(targetPath, 'utf8'), originalBytes);
    });

    it('overwrites existing keyfile when force is true', () => {
      const targetPath = path.join(tmpDir, 'wallet.json');
      saveKeyfile(targetPath, generateKeypair());

      const replacement = generateKeypair();
      saveKeyfile(targetPath, replacement, { force: true });

      const loaded = loadKeyfile(targetPath);
      assert.equal(loaded.did, replacement.did);
      assert.equal(loaded.privateKey, replacement.privateKey);
    });

    it('loadKeyfile returns parsed identity data', () => {
      const targetPath = path.join(tmpDir, 'wallet.json');
      const kp = generateKeypair();
      saveKeyfile(targetPath, kp);

      const loaded = loadKeyfile(targetPath);
      assert.equal(loaded.did, kp.did);
      assert.equal(loaded.address, kp.address);
      assert.equal(loaded.privateKey, kp.privateKey);
      assert.ok(loaded.createdAt);
    });

    it('loadKeyfile throws a clear error when keyfile is missing', () => {
      assert.throws(() => loadKeyfile(path.join(tmpDir, 'missing.json')), /not found/i);
    });

    it('loadKeyfile throws a clear error when keyfile contains invalid JSON', () => {
      const badPath = path.join(tmpDir, 'bad.json');
      fs.writeFileSync(badPath, '{not valid json', 'utf8');
      assert.throws(() => loadKeyfile(badPath), /invalid json/i);
    });

    it('loadKeyfile throws a clear error when required fields are missing', () => {
      const incompletePath = path.join(tmpDir, 'incomplete.json');
      fs.writeFileSync(incompletePath, JSON.stringify({ did: 'did:zero:0x123' }), 'utf8');
      assert.throws(() => loadKeyfile(incompletePath), /malformed|missing/i);
    });
  });
});
