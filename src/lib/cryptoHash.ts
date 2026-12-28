import type { FileMetadata } from '../types/security';

/**
 * Computes a file's SHA-256 hash and Shannon entropy locally via the Web Crypto API.
 * Raw file bytes never leave the user's device.
 */
export async function analyzeFileLocally(file: File): Promise<FileMetadata> {
  const buffer = await file.arrayBuffer();
  const hashBuffer = await crypto.subtle.digest('SHA-256', buffer);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  const sha256 = hashArray.map((b) => b.toString(16).padStart(2, '0')).join('');

  // Sample up to first 2 MB for fast Shannon entropy estimation on large binaries
  const bytes = new Uint8Array(buffer);
  const sampleLen = Math.min(bytes.length, 2 * 1024 * 1024);
  let entropy = 0;

  if (sampleLen > 0) {
    const freq = new Uint32Array(256);
    for (let i = 0; i < sampleLen; i++) {
      freq[bytes[i]]++;
    }
    for (let i = 0; i < 256; i++) {
      const count = freq[i];
      if (count > 0) {
        const p = count / sampleLen;
        entropy -= p * Math.log2(p);
      }
    }
  }

  return {
    fileName: file.name,
    sizeBytes: file.size,
    mimeType: file.type || 'application/octet-stream',
    sha256,
    entropy: Number(entropy.toFixed(2)),
  };
}

export function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
