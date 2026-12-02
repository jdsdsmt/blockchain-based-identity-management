import path from 'node:path';

import { readJsonFile, writePrivateJsonFile } from './storage';

export interface SessionRecord {
  token: string;
  did: string;
  authServerUrl: string;
  storedAt: string;
  expiresIn?: number;
}

export type SaveSessionInput = Omit<SessionRecord, 'storedAt'> & { storedAt?: string };

// Validate that parsed JSON from a session file contains well-formed session fields.
function validateSessionData(data: unknown, sourcePath: string): SessionRecord {
  // Ensure the parsed payload is a plain JSON object.
  if (!data || typeof data !== 'object' || Array.isArray(data)) {
    throw new Error(`Malformed session at ${sourcePath}: expected JSON object`);
  }

  // Verify that all required session string fields are present and non-empty.
  const record = data as Record<string, unknown>;
  const missing = ['token', 'did', 'authServerUrl'].filter(
    (field) =>
      typeof record[field] !== 'string' || (record[field] as string).trim().length === 0
  );
  if (missing.length > 0) {
    throw new Error(
      `Malformed session at ${sourcePath}: missing required field(s): ${missing.join(', ')}`
    );
  }

  return record as unknown as SessionRecord;
}

// Persist an authenticated session JWT to disk with owner-only permissions.
export function saveSession(sessionPath: string, data: SaveSessionInput): SessionRecord {
  // Validate session fields and attach a storage timestamp before writing.
  const resolved = path.resolve(sessionPath);
  validateSessionData(data, resolved);

  const payload: SessionRecord = {
    ...data,
    storedAt: data.storedAt || new Date().toISOString(),
  };

  // Write the session file with 0600 permissions so the JWT stays owner-only.
  writePrivateJsonFile(resolved, payload);
  return payload;
}

// Load and validate an existing session JWT file from disk.
export function loadSession(sessionPath: string): SessionRecord {
  // Read and parse the session file, failing clearly if the user has not logged in yet.
  const resolved = path.resolve(sessionPath);
  const parsed = readJsonFile(resolved, {
    missingMessage: `Session not found at ${resolved}. Run "wallet login" first.`,
    label: 'session',
  });

  // Validate required session fields before returning.
  return validateSessionData(parsed, resolved);
}
