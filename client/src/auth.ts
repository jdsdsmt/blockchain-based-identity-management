import { type Hex } from 'viem';
import { privateKeyToAccount } from 'viem/accounts';

const NONCE_RE = /^[0-9a-f]{64}$/i;

export type FetchLike = (
  input: string | URL | Request,
  init?: RequestInit
) => Promise<Response>;

export interface ChallengePayload {
  did: string;
  nonce: string;
  domain: string;
  issuedAt: string;
}

export interface ChallengeResponse {
  nonce: string;
  expiresIn: number;
  domain: string;
  issuedAt: string;
}

export interface VerifyResponse {
  token: string;
  expiresIn?: number;
}

export interface AuthenticationResult {
  token: string;
  did: string;
  nonce: string;
  domain: string;
  issuedAt: string;
  expiresIn?: number;
}

export interface ProtectedResourceResponse {
  did: string;
  signer?: string;
  resource?: string;
  message?: string;
  data?: Record<string, unknown>;
  timestamp?: string;
  [key: string]: unknown;
}

// Validate that a required string field is present and non-empty.
function requireNonEmptyString(value: unknown, field: string): string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error(`Invalid challenge payload: missing or empty "${field}"`);
  }
  return value;
}

// Strip trailing slashes from an HTTP base URL before appending a route path.
function normalizeBaseUrl(baseUrl: string): string {
  const trimmed = requireNonEmptyString(baseUrl, 'authServerUrl');
  return trimmed.replace(/\/+$/, '');
}

// Send an HTTP request expecting a JSON object response, surfacing HTTP errors clearly.
async function requestJson<T extends Record<string, unknown>>(
  url: string,
  init: RequestInit,
  fetchFn: FetchLike = fetch
): Promise<T> {
  // Execute the HTTP request and wrap low-level network failures.
  let response: Response;
  try {
    response = await fetchFn(url, init);
  } catch (err) {
    throw new Error(`Request to ${url} failed: ${(err as Error).message}`);
  }

  // Read and attempt to parse any JSON response body.
  const rawText = await response.text();
  let parsed: unknown = null;
  if (rawText.length > 0) {
    try {
      parsed = JSON.parse(rawText);
    } catch {
      if (response.ok) {
        throw new Error(`Invalid JSON response from ${url}`);
      }
    }
  }

  // Surface HTTP error status codes alongside any server-supplied error message.
  if (!response.ok) {
    const serverMessage =
      parsed &&
      typeof parsed === 'object' &&
      typeof (parsed as { error?: unknown }).error === 'string'
        ? `: ${(parsed as { error: string }).error}`
        : rawText
          ? `: ${rawText}`
          : '';
    throw new Error(`HTTP ${response.status} from ${url}${serverMessage}`);
  }

  // Ensure successful responses contain a plain JSON object.
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`Invalid response body from ${url}: expected JSON object`);
  }

  return parsed as T;
}

// Send a JSON POST request and parse its JSON response.
async function postJson<T extends Record<string, unknown>>(
  url: string,
  payload: unknown,
  fetchFn: FetchLike = fetch
): Promise<T> {
  return requestJson<T>(
    url,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    },
    fetchFn
  );
}

// Build the canonical EIP-191 challenge message bound to DID, domain, nonce, and timestamp.
export function buildChallengeMessage(payload: ChallengePayload): string {
  // Validate all domain-binding fields so nothing is signed with empty values.
  const did = requireNonEmptyString(payload.did, 'did');
  const domain = requireNonEmptyString(payload.domain, 'domain');
  const nonce = requireNonEmptyString(payload.nonce, 'nonce');
  const issuedAt = requireNonEmptyString(payload.issuedAt, 'issuedAt');

  // Format lines in a fixed canonical order so the server can reconstruct the exact message.
  return [
    'DID Authentication Challenge',
    `DID: ${did}`,
    `Domain: ${domain}`,
    `Nonce: ${nonce}`,
    `Issued At: ${issuedAt}`,
  ].join('\n');
}

// Deterministically sign a challenge payload using the wallet's secp256k1 private key (RFC 6979 / EIP-191).
export async function signChallenge({
  privateKey,
  challenge,
}: {
  privateKey: Hex;
  challenge: ChallengePayload;
}): Promise<Hex> {
  // Derive the signing account and sign the canonical EIP-191 challenge string.
  const account = privateKeyToAccount(privateKey);
  const message = buildChallengeMessage(challenge);
  return account.signMessage({ message });
}

// Request a single-use authentication challenge from POST /auth/challenge.
export async function requestChallenge({
  authServerUrl,
  did,
  fetchFn = fetch,
}: {
  authServerUrl: string;
  did: string;
  fetchFn?: FetchLike;
}): Promise<ChallengeResponse> {
  // Submit the local DID to /auth/challenge.
  const validDid = requireNonEmptyString(did, 'did');
  const url = `${normalizeBaseUrl(authServerUrl)}/auth/challenge`;
  const data = await postJson<Record<string, unknown>>(url, { did: validDid }, fetchFn);

  // Validate the returned 32-byte hex nonce and domain/timestamp metadata.
  const nonce = requireNonEmptyString(data.nonce, 'nonce');
  if (!NONCE_RE.test(nonce)) {
    throw new Error('Invalid challenge response: "nonce" must be a 64-character hex string');
  }

  const domain = requireNonEmptyString(data.domain, 'domain');
  const issuedAt = requireNonEmptyString(data.issuedAt, 'issuedAt');
  const expiresIn = typeof data.expiresIn === 'number' ? data.expiresIn : 60;

  return { nonce, expiresIn, domain, issuedAt };
}

// Submit { did, nonce, signature } to POST /auth/verify and extract the returned session JWT.
export async function submitChallengeProof({
  authServerUrl,
  did,
  nonce,
  signature,
  fetchFn = fetch,
}: {
  authServerUrl: string;
  did: string;
  nonce: string;
  signature: Hex;
  fetchFn?: FetchLike;
}): Promise<VerifyResponse> {
  // Post the signed proof to /auth/verify.
  const url = `${normalizeBaseUrl(authServerUrl)}/auth/verify`;
  const data = await postJson<Record<string, unknown>>(
    url,
    { did, nonce, signature },
    fetchFn
  );

  // Extract the session JWT from the response body.
  const rawToken = data.token ?? data.accessToken ?? data.jwt;
  if (typeof rawToken !== 'string' || rawToken.trim().length === 0) {
    throw new Error('Invalid verify response: missing session token');
  }

  const result: VerifyResponse = { token: rawToken };
  if (typeof data.expiresIn === 'number') {
    result.expiresIn = data.expiresIn;
  }
  return result;
}

// Execute the full challenge-response login flow: request nonce, sign deterministically, and verify.
export async function authenticateWallet({
  authServerUrl,
  did,
  privateKey,
  fetchFn = fetch,
}: {
  authServerUrl: string;
  did: string;
  privateKey: Hex;
  fetchFn?: FetchLike;
}): Promise<AuthenticationResult> {
  // Fetch a fresh single-use nonce bound to the server domain.
  const challenge = await requestChallenge({ authServerUrl, did, fetchFn });

  // Sign the challenge payload deterministically with the local secp256k1 key.
  const signature = await signChallenge({
    privateKey,
    challenge: {
      did,
      nonce: challenge.nonce,
      domain: challenge.domain,
      issuedAt: challenge.issuedAt,
    },
  });

  // Submit the signature proof and return the resulting session token.
  const verified = await submitChallengeProof({
    authServerUrl,
    did,
    nonce: challenge.nonce,
    signature,
    fetchFn,
  });

  return {
    token: verified.token,
    did,
    nonce: challenge.nonce,
    domain: challenge.domain,
    issuedAt: challenge.issuedAt,
    expiresIn: verified.expiresIn,
  };
}

// Access GET /api/protected-resource using a Bearer session JWT.
export async function fetchProtectedResource({
  authServerUrl,
  token,
  fetchFn = fetch,
}: {
  authServerUrl: string;
  token: string;
  fetchFn?: FetchLike;
}): Promise<ProtectedResourceResponse> {
  // Validate required inputs before issuing an outbound HTTP request.
  const validToken = requireNonEmptyString(token, 'token');
  const url = `${normalizeBaseUrl(authServerUrl)}/api/protected-resource`;

  // Send the Bearer JWT in the Authorization header and parse the JSON response.
  const data = await requestJson<Record<string, unknown>>(
    url,
    {
      method: 'GET',
      headers: { Authorization: `Bearer ${validToken}` },
    },
    fetchFn
  );

  // Confirm the server returned the authenticated DID claim alongside the resource payload.
  const did = requireNonEmptyString(data.did, 'did');
  return {
    ...(data as ProtectedResourceResponse),
    did,
  };
}
