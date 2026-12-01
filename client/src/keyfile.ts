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

// Generate a secp256k1 keypair and derive `did:zero:<lowercase-address>`.
export function generateKeypair(): Keypair {
  const privateKey = generatePrivateKey();
  const account = privateKeyToAccount(privateKey);
  // Lowercase consistently because IdentityRegistry hashes raw DID string bytes.
  const address = account.address.toLowerCase() as Address;
  return {
    did: `did:zero:${address}`,
    address,
    privateKey,
  };
}

function validateKeyfileData(data: unknown, sourcePath: string): WalletRecord {
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error(`Malformed keyfile at ${sourcePath}: expected JSON object`);
  }

  const record = data as Record<string, unknown>;
  const missing = ['did', 'address', 'privateKey'].filter(
    (field) => typeof record[field] !== 'string' || (record[field] as string).length === 0
  );
  if (missing.length > 0) {
    throw new Error(
      `Malformed keyfile at ${sourcePath}: missing required field(s): ${missing.join(', ')}`
    );
  }

  if (!isAddress(record.address as string)) {
    throw new Error(`Malformed keyfile at ${sourcePath}: invalid EVM address`);
  }
  if (!PRIVATE_KEY_RE.test(record.privateKey as string)) {
    throw new Error(`Malformed keyfile at ${sourcePath}: invalid private key format`);
  }

  return record as unknown as WalletRecord;
}

// Persist keyfile with 0600 permissions; refuse overwrites unless `force` is true.
export function saveKeyfile(
  keyfilePath: string,
  data: SaveKeyfileInput,
  { force = false }: { force?: boolean } = {}
): WalletRecord {
  const resolved = path.resolve(keyfilePath);
  if (fs.existsSync(resolved) && !force) {
    throw new Error(
      `Keyfile already exists at ${resolved}. Re-run with --force to overwrite.`
    );
  }

  validateKeyfileData(data, resolved);

  const payload: WalletRecord = {
    ...data,
    createdAt: data.createdAt || new Date().toISOString(),
  };

  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, `${JSON.stringify(payload, null, 2)}\n`, {
    encoding: 'utf8',
    mode: 0o600,
  });

  if (process.platform !== 'win32') {
    fs.chmodSync(resolved, 0o600);
  }

  return payload;
}

export function loadKeyfile(keyfilePath: string): WalletRecord {
  const resolved = path.resolve(keyfilePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`Keyfile not found at ${resolved}. Run "wallet register" first.`);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(fs.readFileSync(resolved, 'utf8'));
  } catch (err) {
    throw new Error(`Invalid JSON in keyfile at ${resolved}: ${(err as Error).message}`);
  }

  return validateKeyfileData(parsed, resolved);
}
