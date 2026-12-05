// Unit tests for 0600 session JWT persistence and validation.
import { afterEach, beforeEach, describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { loadSession, saveSession } from '../src/session';

describe('session module', () => {
  let tmpDir: string;

  // Create an isolated temporary directory before each test case.
  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wallet-session-test-'));
  });

  // Clean up temporary session files after each test case.
  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  describe('saveSession and loadSession', () => {
    it('creates parent directories, writes session JSON with storedAt, and sets 0600 permissions on POSIX', () => {
      // Save a session into a nested non-existent directory.
      const targetPath = path.join(tmpDir, 'nested', 'dir', 'session.json');
      const saved = saveSession(targetPath, {
        token: 'jwt.header.sig',
        did: 'did:zero:0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a',
        authServerUrl: 'http://auth-server:3000',
        expiresIn: 900,
      });

      // Inspect the written JSON payload and timestamp.
      assert.equal(fs.existsSync(targetPath), true);
      const raw = JSON.parse(fs.readFileSync(targetPath, 'utf8'));
      assert.equal(raw.token, 'jwt.header.sig');
      assert.equal(raw.did, 'did:zero:0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a');
      assert.equal(raw.authServerUrl, 'http://auth-server:3000');
      assert.equal(raw.expiresIn, 900);
      assert.ok(raw.storedAt);
      assert.equal(Number.isNaN(Date.parse(raw.storedAt)), false);
      assert.deepEqual(saved, raw);

      // Verify owner-only permissions on POSIX platforms.
      if (process.platform !== 'win32') {
        assert.equal(fs.statSync(targetPath).mode & 0o777, 0o600);
      }
    });

    it('overwrites an existing session file on subsequent logins', () => {
      // Write an initial session and then overwrite it with a new login session.
      const targetPath = path.join(tmpDir, 'session.json');
      saveSession(targetPath, {
        token: 'old.jwt.token',
        did: 'did:zero:0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a',
        authServerUrl: 'http://auth-server:3000',
      });

      saveSession(targetPath, {
        token: 'new.jwt.token',
        did: 'did:zero:0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a',
        authServerUrl: 'http://localhost:3000',
      });

      // Confirm the loaded session reflects the newer login.
      const loaded = loadSession(targetPath);
      assert.equal(loaded.token, 'new.jwt.token');
      assert.equal(loaded.authServerUrl, 'http://localhost:3000');
    });

    it('rejects missing or empty required fields when saving', () => {
      // Attempt to save with an empty token and ensure no file is created.
      const targetPath = path.join(tmpDir, 'session.json');
      assert.throws(
        () =>
          saveSession(targetPath, {
            token: '',
            did: 'did:zero:0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a',
            authServerUrl: 'http://auth-server:3000',
          }),
        /token/i
      );
      assert.equal(fs.existsSync(targetPath), false);
    });

    it('loadSession throws clear errors when missing, invalid JSON, or malformed', () => {
      // Verify missing session files fail with a helpful not-found error.
      assert.throws(
        () => loadSession(path.join(tmpDir, 'missing.json')),
        /not found/i
      );

      // Verify corrupt JSON fails with an invalid-JSON error.
      const badJsonPath = path.join(tmpDir, 'bad.json');
      fs.writeFileSync(badJsonPath, '{not valid json', 'utf8');
      assert.throws(() => loadSession(badJsonPath), /invalid json/i);

      // Verify partial objects missing required fields fail validation.
      const incompletePath = path.join(tmpDir, 'incomplete.json');
      fs.writeFileSync(incompletePath, JSON.stringify({ did: 'did:zero:0x123' }), 'utf8');
      assert.throws(() => loadSession(incompletePath), /malformed|missing/i);
    });
  });
});
