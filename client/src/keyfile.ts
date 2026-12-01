import fs from 'node:fs';
import path from 'node:path';
import { type Address, type Hex, isAddress } from 'viem';
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts';

const PRIVATE_KEY_RE = /^0x[0-9a-f]{64}$/i;

export interface Keypair {
  did: string;
  address: Address;
  privateKey: Hex;
}

export interface WalletRecord extends Keypair {
  createdAt: string;
  contractAddress?: Address;
  txHash?: Hex;
  metadata?: string;
}

export type SaveKeyfileInput = Keypair & Partial<Omit<WalletRecord, keyof Keypair>>;

// Generate a secp256k1 keypair and derive its did:zero identifier.
export function generateKeypair(): Keypair {
  // Derive a random private key and its corresponding Ethereum address.
  const privateKey = generatePrivateKey();
  const account = privateKeyToAccount(privateKey);
  const address = account.address.toLowerCase() as Address;

  // Format the DID using lowercase hex so on-chain DID hashing stays consistent.
  return {
    did: `did:zero:${address}`,
    address,
    privateKey,
  };
}

// Validate that parsed JSON from a keyfile contains well-formed identity fields.
function validateKeyfileData(data: unknown, sourcePath: string): WalletRecord {
  // Ensure the parsed payload is a plain JSON object.
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error(`Malformed keyfile at ${sourcePath}: expected JSON object`);
  }

  // Verify that all required string fields are present and non-empty.
  const record = data as Record<string, unknown>;
  const missing = ['did', 'address', 'privateKey'].filter(
    (field) => typeof record[field] !== 'string' || (record[field] as string).length === 0
  );
  if (missing.length > 0) {
    throw new Error(
      `Malformed keyfile at ${sourcePath}: missing required field(s): ${missing.join(', ')}`
    );
  }

  // Check EVM address and 32-byte private key formats.
  if (!isAddress(record.address as string)) {
    throw new Error(`Malformed keyfile at ${sourcePath}: invalid EVM address`);
  }
  if (!PRIVATE_KEY_RE.test(record.privateKey as string)) {
    throw new Error(`Malformed keyfile at ${sourcePath}: invalid private key format`);
  }

  return record as unknown as WalletRecord;
}

// Persist wallet identity JSON to disk with owner-only permissions.
export function saveKeyfile(
  keyfilePath: string,
  data: SaveKeyfileInput,
  { force = false }: { force?: boolean } = {}
): WalletRecord {
  // Abort if a keyfile already exists and overwrite was not requested.
  const resolved = path.resolve(keyfilePath);
  if (fs.existsSync(resolved) && !force) {
    throw new Error(
      `Keyfile already exists at ${resolved}. Re-run with --force to overwrite.`
    );
  }

  // Validate fields and attach a creation timestamp before writing.
  validateKeyfileData(data, resolved);
  const payload: WalletRecord = {
    ...data,
    createdAt: data.createdAt || new Date().toISOString(),
  };

  // Create parent directories and write the keyfile with 0600 mode.
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, `${JSON.stringify(payload, null, 2)}\n`, {
    encoding: 'utf8',
    mode: 0o600,
  });

  // Explicitly apply 0600 on POSIX when overwriting an existing file.
  if (process.platform !== 'win32') {
    fs.chmodSync(resolved, 0o600);
  }

  return payload;
}

// Load and validate an existing wallet keyfile from disk.
export function loadKeyfile(keyfilePath: string): WalletRecord {
  // Fail early with a helpful message if no wallet file exists yet.
  const resolved = path.resolve(keyfilePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Keyfile not found at ${resolved}. Run "wallet register" first.`);
  }

  // Read and parse the JSON file from disk.
  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(resolved, 'utf8'));
  } catch (err) {
    throw new Error(`Invalid JSON in keyfile at ${resolved}: ${(err as Error).message}`);
  }

  // Validate required identity fields before returning.
  return validateKeyfileData(parsed, resolved);
}
