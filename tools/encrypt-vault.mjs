// Encrypts the vault letter so only the right answer can open it.
// Usage: node tools/encrypt-vault.mjs letter.txt "always"
// Paste the printed lines over the `vault: { ... }` block in index.html.
// Never commit letter.txt — that would publish the letter in plain text again.
import { readFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';

const ITERATIONS = 600000;
const b64 = u8 => Buffer.from(u8).toString('base64');

// Must match the normalisation in index.html's initVault.
export const normalize = s => s.trim().toLowerCase().replace(/[^\p{L}\p{N}\s]/gu, '');

export async function encryptVault(letter, answer) {
  const { subtle } = globalThis.crypto;
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const base = await subtle.importKey('raw', new TextEncoder().encode(normalize(answer)), 'PBKDF2', false, ['deriveKey']);
  const key = await subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  const data = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(letter)));
  return { iterations: ITERATIONS, salt: b64(salt), iv: b64(iv), data: b64(data) };
}

export async function decryptVault(v, answer) {
  const { subtle } = globalThis.crypto;
  const b = s => Uint8Array.from(Buffer.from(s, 'base64'));
  const base = await subtle.importKey('raw', new TextEncoder().encode(normalize(answer)), 'PBKDF2', false, ['deriveKey']);
  const key = await subtle.deriveKey({ name: 'PBKDF2', salt: b(v.salt), iterations: v.iterations, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  return new TextDecoder().decode(await subtle.decrypt({ name: 'AES-GCM', iv: b(v.iv) }, key, b(v.data)));
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [file, answer] = process.argv.slice(2);
  if (!file || !answer) { console.error('Usage: node tools/encrypt-vault.mjs letter.txt "answer"'); process.exit(1); }
  const v = await encryptVault(readFileSync(file, 'utf8'), answer);
  console.log(`    iterations: ${v.iterations},\n    salt: "${v.salt}",\n    iv: "${v.iv}",\n    data: "${v.data}"`);
}
