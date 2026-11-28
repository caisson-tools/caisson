import fs from 'node:fs';
import path from 'node:path';
import { sha256Hex } from '../db/sqlite.js';

export class ContentAddressedBlobStore {
  constructor(private readonly blobRoot: string) {
    fs.mkdirSync(blobRoot, { recursive: true });
  }

  blobPath(hash: string): string {
    if (!/^[a-f0-9]{64}$/.test(hash)) {
      throw new Error(`Invalid SHA-256 blob key: ${hash}`);
    }
    return path.join(this.blobRoot, hash.slice(0, 2), hash);
  }

  putBlob(content: Buffer): { sha256: string; sizeBytes: number } {
    const hash = sha256Hex(content);
    const dest = this.blobPath(hash);
    fs.mkdirSync(path.dirname(dest), { recursive: true });
    if (!fs.existsSync(dest)) {
      fs.writeFileSync(dest, content);
    }
    return { sha256: hash, sizeBytes: content.length };
  }

  hasBlob(hash: string): boolean {
    return fs.existsSync(this.blobPath(hash));
  }

  getBlob(hash: string): Buffer | null {
    const p = this.blobPath(hash);
    if (!fs.existsSync(p)) return null;
    const data = fs.readFileSync(p);
    if (sha256Hex(data) !== hash) {
      throw new Error(`Blob integrity check failed for ${hash}`);
    }
    return data;
  }
}
