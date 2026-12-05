// Unit tests for wallet runtime configuration defaults and environment overrides.
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';

import {
  DEFAULT_AUTH_SERVER_URL,
  DEFAULT_DEPLOYMENT_FILE,
  DEFAULT_KEYFILE_PATH,
  DEFAULT_RPC_URL,
  getConfig,
} from '../src/config';

describe('config module', () => {
  it('returns default endpoints and derives sessionPath next to keyfilePath', () => {
    // Load config with an empty environment and check default endpoints/paths.
    const cfg = getConfig({});

    assert.equal(cfg.rpcUrl, DEFAULT_RPC_URL);
    assert.equal(cfg.deploymentFile, DEFAULT_DEPLOYMENT_FILE);
    assert.equal(cfg.keyfilePath, DEFAULT_KEYFILE_PATH);
    assert.equal(cfg.authServerUrl, DEFAULT_AUTH_SERVER_URL);
    assert.equal(
      cfg.sessionPath,
      path.join(path.dirname(DEFAULT_KEYFILE_PATH), 'session.json')
    );
  });

  it('derives sessionPath from overridden KEYFILE_PATH when SESSION_PATH is unset', () => {
    // Override only KEYFILE_PATH and confirm sessionPath follows its parent directory.
    const cfg = getConfig({
      KEYFILE_PATH: '/custom/dir/my-wallet.json',
    });

    assert.equal(cfg.keyfilePath, '/custom/dir/my-wallet.json');
    assert.equal(cfg.sessionPath, path.join('/custom/dir', 'session.json'));
  });

  it('honors AUTH_SERVER_URL and SESSION_PATH environment overrides', () => {
    // Override auth server URL and session path explicitly via env vars.
    const cfg = getConfig({
      AUTH_SERVER_URL: 'http://localhost:3000',
      KEYFILE_PATH: '/tmp/wallet.json',
      SESSION_PATH: '/var/tmp/session.json',
    });

    assert.equal(cfg.authServerUrl, 'http://localhost:3000');
    assert.equal(cfg.sessionPath, '/var/tmp/session.json');
  });
});
