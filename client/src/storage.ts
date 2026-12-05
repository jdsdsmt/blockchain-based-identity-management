import fs from 'node:fs';
import path from 'node:path';

// Write JSON data to disk creating parent directories and restricting permissions to 0600 on POSIX.
export function writePrivateJsonFile(filePath: string, payload: unknown): void {
  // Ensure parent directories exist and write formatted JSON with 0600 mode.
  const resolved = path.resolve(filePath);
  fs.mkdirSync(path.dirname(resolved), { recursive: true });
  fs.writeFileSync(resolved, `${JSON.stringify(payload, null, 2)}\n`, {
    encoding: 'utf8',
    mode: 0o600,
  });

  // Explicitly apply 0600 on POSIX when overwriting an existing file.
  if (process.platform !== 'win32') {
    fs.chmodSync(resolved, 0o600);
  }
}

// Read and parse a JSON file from disk, throwing clear errors when missing or malformed.
export function readJsonFile(
  filePath: string,
  { missingMessage, label }: { missingMessage: string; label: string }
): unknown {
  // Abort early with a domain-specific message if the target file is absent.
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(missingMessage);
  }

  // Read and parse the JSON file from disk.
  try {
    return JSON.parse(fs.readFileSync(resolved, 'utf8'));
  } catch (err) {
    throw new Error(`Invalid JSON in ${label} at ${resolved}: ${(err as Error).message}`);
  }
}
