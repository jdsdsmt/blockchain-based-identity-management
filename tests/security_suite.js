/*
 * security_suite.js
 * Automated adversarial & security verification suite (Issue #9).
 *
 * Runs against the LIVE Docker Compose stack (Anvil blockchain, deployed
 * IdentityRegistry contract, Redis, auth-server) and acts out each attack
 * from our proposal's "Evaluation and Testing" section:
 *
 *   1. Baseline        - a registered DID logs in and reaches the protected API (200)
 *   2. Altered sig     - flipping 1 byte of the signature / signed nonce is rejected (401)
 *   3. Invalid key     - signing with an unregistered key or another user's key is rejected (401)
 *   4. Replay          - resubmitting an already-used { did, nonce, signature } is rejected (401)
 *   5. Expired nonce   - submitting after the 60s Redis TTL is rejected (401)
 *
 * Every run registers brand new DIDs with fresh keys, so it can be run
 * over and over without restarting the stack.
 *
 * How to run (stack must be up: docker compose up --build):
 *   cd tests && npm install && npm test
 *
 * Exit code is 0 if every check passes and 1 otherwise, so it can be used in CI.
 */



const fs = require('fs');
const {
  createPublicClient,
  createWalletClient,
  http,
  isAddress,
} = require('viem');
const { privateKeyToAccount, generatePrivateKey } = require('viem/accounts');
const { foundry } = require('viem/chains');

//config

//where the services live (defaults work when running from the host)
const AUTH_SERVER_URL = (process.env.AUTH_SERVER_URL || 'http://localhost:3000').replace(/\/+$/, '');
const RPC_URL = process.env.RPC_URL || 'http://localhost:8545';
const DEPLOYMENT_FILE = process.env.DEPLOYMENT_FILE || '';

//Anvil's default account #0 (publicly known test key, funded by Anvil). Pays gas to register test DIDs.
const FUNDER_KEY =
  process.env.PRIVATE_KEY || '0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';

//first contract deployed by account #0 on a fresh Anvil chain always lands here
const DEFAULT_CONTRACT_ADDRESS = '0x5FbDB2315678afecb367f032d93F642f64180aa3';

//nonce TTL on the server is 60s, so wait a bit longer than that
const EXPIRY_WAIT_SECONDS = Number(process.env.EXPIRY_WAIT_SECONDS || 62);

//set SKIP_EXPIRY=1 to skip the slow expired-nonce test while iterating
const SKIP_EXPIRY = process.env.SKIP_EXPIRY === '1';

//only the contract function the suite needs (register a DID)
const REGISTRY_ABI = [
  {
    type: 'function',
    name: 'register',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'did', type: 'string' },
      { name: 'signer', type: 'address' },
      { name: 'metadata', type: 'string' },
    ],
    outputs: [],
  },
];



//helpers

//figure out where the IdentityRegistry contract is deployed
function resolveContractAddress() {
  if (process.env.CONTRACT_ADDRESS && isAddress(process.env.CONTRACT_ADDRESS)) {
    return { address: process.env.CONTRACT_ADDRESS, source: 'CONTRACT_ADDRESS env' };
  }
  if (DEPLOYMENT_FILE && fs.existsSync(DEPLOYMENT_FILE)) {
    const { contractAddress } = JSON.parse(fs.readFileSync(DEPLOYMENT_FILE, 'utf8'));
    if (isAddress(contractAddress)) return { address: contractAddress, source: DEPLOYMENT_FILE };
  }
  return { address: DEFAULT_CONTRACT_ADDRESS, source: 'default Anvil address' };
}

//exact message the client signs (must match client/src/auth.ts and server/src/verify.js)
function buildChallengeMessage({ did, domain, nonce, issuedAt }) {
  return [
    'DID Authentication Challenge',
    `DID: ${did}`,
    `Domain: ${domain}`,
    `Nonce: ${nonce}`,
    `Issued At: ${issuedAt}`,
  ].join('\n');
}

//unique DID per run so the suite can be re-run without AlreadyRegistered errors
function uniqueDid(label) {
  const rand = Math.random().toString(36).slice(2, 8);
  return `did:zero:suite-${label}-${Date.now()}-${rand}`;
}

//flip one byte of a 0x-prefixed hex string (byteIndex counts bytes after the 0x)
function flipByte(hex, byteIndex) {
  const pos = 2 + byteIndex * 2;
  const original = parseInt(hex.slice(pos, pos + 2), 16);
  const flipped = (original ^ 0xff).toString(16).padStart(2, '0');
  return hex.slice(0, pos) + flipped + hex.slice(pos + 2);
}

//small HTTP helpers that return { status, body }
async function postJson(route, body) {
  const res = await fetch(`${AUTH_SERVER_URL}${route}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  let parsed = null;
  try { parsed = await res.json(); } catch { /* empty body */ }
  return { status: res.status, body: parsed };
}

async function getProtected(token) {
  const headers = token ? { Authorization: `Bearer ${token}` } : {};
  const res = await fetch(`${AUTH_SERVER_URL}/api/protected-resource`, { headers });
  let parsed = null;
  try { parsed = await res.json(); } catch { /* empty body */ }
  return { status: res.status, body: parsed };
}

//step 1 of login: ask the server for a challenge for this DID
async function requestChallenge(did) {
  const { status, body } = await postJson('/auth/challenge', { did });
  if (status !== 200) throw new Error(`/auth/challenge returned ${status}: ${JSON.stringify(body)}`);
  return body; // { nonce, expiresIn, domain, issuedAt }
}

//step 2 of login: sign the challenge (overrides let attacks tamper with the message)
async function signChallenge(account, did, challenge, overrides = {}) {
  const message = buildChallengeMessage({
    did,
    domain: challenge.domain,
    nonce: challenge.nonce,
    issuedAt: challenge.issuedAt,
    ...overrides,
  });
  return account.signMessage({ message });
}




//results

const results = [];

//record one check: expected vs actual HTTP status
function check(group, name, expected, actual, detail = '') {
  const pass = expected === actual;
  results.push({ group, name, expected, actual, pass, detail });
  const mark = pass ? 'PASS' : 'FAIL';
  console.log(`  [${mark}] ${name}  (expected ${expected}, got ${actual})${detail ? '  ' + detail : ''}`);
}




//main

async function main() {
  console.log('DID Security Verification Suite');
  console.log('================================');

  //make sure the stack is reachable before running attacks
  const health = await fetch(`${AUTH_SERVER_URL}/health`).catch(() => null);
  if (!health || !health.ok) {
    throw new Error(`auth-server not reachable at ${AUTH_SERVER_URL}. Is "docker compose up" running?`);
  }

  const { address: contractAddress, source } = resolveContractAddress();
  console.log(`auth-server : ${AUTH_SERVER_URL}`);
  console.log(`blockchain  : ${RPC_URL}`);
  console.log(`registry    : ${contractAddress} (${source})\n`);

  const transport = http(RPC_URL);
  const publicClient = createPublicClient({ chain: foundry, transport });
  const funder = createWalletClient({ account: privateKeyToAccount(FUNDER_KEY), chain: foundry, transport });

  //register a DID on-chain: funder pays gas and owns it, `signer` is the login key
  async function registerDid(did, signerAddress) {
    const hash = await funder.writeContract({
      address: contractAddress,
      abi: REGISTRY_ABI,
      functionName: 'register',
      args: [did, signerAddress, ''],
    });
    const receipt = await publicClient.waitForTransactionReceipt({ hash });
    if (receipt.status !== 'success') throw new Error(`register(${did}) reverted`);
  }

  //setup: two legitimate users (alice, bob) and one attacker key that is never registered
  console.log('Setup: registering test identities on-chain...');
  const alice = privateKeyToAccount(generatePrivateKey());
  const bob = privateKeyToAccount(generatePrivateKey());
  const mallory = privateKeyToAccount(generatePrivateKey()); // never registered
  const aliceDid = uniqueDid('alice');
  const bobDid = uniqueDid('bob');
  await registerDid(aliceDid, alice.address);
  await registerDid(bobDid, bob.address);
  console.log(`  alice: ${aliceDid}`);
  console.log(`  bob  : ${bobDid}\n`);

  //baseline: the happy path must work, otherwise the 401s below prove nothing
  console.log('1. Baseline Test');
  const t0 = Date.now();
  const ch = await requestChallenge(aliceDid);
  const sig = await signChallenge(alice, aliceDid, ch);
  const login = await postJson('/auth/verify', { did: aliceDid, nonce: ch.nonce, signature: sig });
  const loginMs = Date.now() - t0;
  check('Baseline', 'Registered DID completes challenge-response login', 200, login.status, `(${loginMs} ms)`);

  const token = login.body && login.body.token;
  const resource = await getProtected(token);
  check('Baseline', 'Access /api/protected-resource with session token', 200, resource.status);

  const noToken = await getProtected(null);
  check('Baseline', 'Access /api/protected-resource with NO token is denied', 401, noToken.status);

  const forgedToken = token ? token.slice(0, -4) + (token.endsWith('AAAA') ? 'BBBB' : 'AAAA') : 'x.y.z';
  const badToken = await getProtected(forgedToken);
  check('Baseline', 'Access /api/protected-resource with tampered JWT is denied', 401, badToken.status);

  //save alice's successful login for the replay test
  const usedProof = { did: aliceDid, nonce: ch.nonce, signature: sig };

  //altered signature / payload
  console.log('\n2. Altered Signature Test');
  {
    const c = await requestChallenge(aliceDid);
    const s = await signChallenge(alice, aliceDid, c);
    const tampered = flipByte(s, 10); // flip byte 10 of the signature (inside r)
    const r = await postJson('/auth/verify', { did: aliceDid, nonce: c.nonce, signature: tampered });
    check('Altered', 'Signature with 1 byte flipped is rejected', 401, r.status);
  }
  {
    const c = await requestChallenge(aliceDid);
    const s = await signChallenge(alice, aliceDid, c);
    const tampered = flipByte(s, 64); // flip the recovery byte (v)
    const r = await postJson('/auth/verify', { did: aliceDid, nonce: c.nonce, signature: tampered });
    check('Altered', 'Signature with recovery byte (v) flipped is rejected', 401, r.status);
  }
  {
    //alice signs a message with 1 byte of the nonce changed, then submits the real nonce
    const c = await requestChallenge(aliceDid);
    const alteredNonce = flipByte('0x' + c.nonce, 0).slice(2);
    const s = await signChallenge(alice, aliceDid, c, { nonce: alteredNonce });
    const r = await postJson('/auth/verify', { did: aliceDid, nonce: c.nonce, signature: s });
    check('Altered', 'Signature over a nonce with 1 byte altered is rejected', 401, r.status);
  }
  {
    //MITM / phishing relay: signature made for a different domain
    const c = await requestChallenge(aliceDid);
    const s = await signChallenge(alice, aliceDid, c, { domain: 'evil-site.example' });
    const r = await postJson('/auth/verify', { did: aliceDid, nonce: c.nonce, signature: s });
    check('Altered', 'Signature bound to a different domain (MITM relay) is rejected', 401, r.status);
  }

  //invalid key
  console.log('\n3. Invalid Key Test');
  {
    const c = await requestChallenge(aliceDid);
    const s = await signChallenge(mallory, aliceDid, c);
    const r = await postJson('/auth/verify', { did: aliceDid, nonce: c.nonce, signature: s });
    check('Invalid key', "Valid nonce signed with an unregistered keypair is rejected", 401, r.status);
  }
  {
    const c = await requestChallenge(aliceDid);
    const s = await signChallenge(bob, aliceDid, c);
    const r = await postJson('/auth/verify', { did: aliceDid, nonce: c.nonce, signature: s });
    check('Invalid key', "Valid nonce signed with another user's (bob's) key is rejected", 401, r.status);
  }
  {
    const unregisteredDid = uniqueDid('ghost');
    const c = await requestChallenge(unregisteredDid);
    const s = await signChallenge(mallory, unregisteredDid, c);
    const r = await postJson('/auth/verify', { did: unregisteredDid, nonce: c.nonce, signature: s });
    check('Invalid key', 'Login for a DID that is not registered on-chain is rejected', 401, r.status);
  }

  //replay
  console.log('\n4. Reused Nonce (Replay) Test');
  {
    const r = await postJson('/auth/verify', usedProof);
    check('Replay', 'Resubmitting the already-verified baseline payload is rejected', 401, r.status);
  }
  {
    //bob tries to use a nonce that was issued to alice
    const c = await requestChallenge(aliceDid);
    const s = await signChallenge(bob, bobDid, c);
    const r = await postJson('/auth/verify', { did: bobDid, nonce: c.nonce, signature: s });
    check('Replay', "Using a nonce issued to a different DID is rejected", 401, r.status);
  }

  //expired nonce (slow, so it runs last)
  console.log('\n5. Expired Nonce Test');
  if (SKIP_EXPIRY) {
    console.log('  [SKIP] SKIP_EXPIRY=1 set');
  } else {
    const c = await requestChallenge(aliceDid);
    const s = await signChallenge(alice, aliceDid, c); // valid signature, signed immediately
    console.log(`  waiting ${EXPIRY_WAIT_SECONDS}s for the ${c.expiresIn}s nonce TTL to pass...`);
    await new Promise((resolve) => setTimeout(resolve, EXPIRY_WAIT_SECONDS * 1000));
    const r = await postJson('/auth/verify', { did: aliceDid, nonce: c.nonce, signature: s });
    check('Expired', `Valid signature submitted after the TTL is rejected`, 401, r.status);
  }

  //summary
  const passed = results.filter((r) => r.pass).length;
  console.log('\n================================');
  console.log(`Result: ${passed}/${results.length} checks passed`);
  if (passed !== results.length) {
    console.log('Failed checks:');
    for (const r of results.filter((x) => !x.pass)) {
      console.log(`  - [${r.group}] ${r.name}: expected ${r.expected}, got ${r.actual}`);
    }
    process.exitCode = 1;
  }
}






main().catch((err) => {
  console.error(`\nSuite aborted: ${err.message}`);
  process.exitCode = 1;
});


