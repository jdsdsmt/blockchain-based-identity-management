const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { isAddress } = require('viem');
const { privateKeyToAccount } = require('viem/accounts');

const { generateKeypair, saveKeyfile, loadKeyfile } = require('../src/keyfile');

describe('keyfile module', () => {
  let tmpDir;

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
        const mode = fs.statSync(targetPath).mode & 0o777;
        assert.equal(mode, 0o600);
      }
    });

    it('throws and leaves existing keyfile untouched when force is false', () => {
      const targetPath = path.join(tmpDir, 'wallet.json');
      const original = generateKeypair();
      saveKeyfile(targetPath, original);
      const originalBytes = fs.readFileSync(targetPath, 'utf8');

      const replacement = generateKeypair();
      assert.throws(
        () => saveKeyfile(targetPath, replacement, { force: false }),
        /already exists/i
      );

      assert.equal(fs.readFileSync(targetPath, 'utf8'), originalBytes);
    });

    it('overwrites existing keyfile when force is true', () => {
      const targetPath = path.join(tmpDir, 'wallet.json');
      const original = generateKeypair();
      saveKeyfile(targetPath, original);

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
      const missingPath = path.join(tmpDir, 'missing.json');
      assert.throws(() => loadKeyfile(missingPath), /not found|does not exist|missing/i);
    });

    it('loadKeyfile throws a clear error when keyfile contains invalid JSON', () => {
      const badPath = path.join(tmpDir, 'bad.json');
      fs.writeFileSync(badPath, '{not valid json', 'utf8');
      assert.throws(() => loadKeyfile(badPath), /invalid|malformed|parse/i);
    });

    it('loadKeyfile throws a clear error when required fields are missing', () => {
      const incompletePath = path.join(tmpDir, 'incomplete.json');
      fs.writeFileSync(incompletePath, JSON.stringify({ did: 'did:zero:0x123' }), 'utf8');
      assert.throws(() => loadKeyfile(incompletePath), /malformed|missing/i);
    });
  });
});
