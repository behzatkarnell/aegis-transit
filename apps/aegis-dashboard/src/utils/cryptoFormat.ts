import type { ByteLike } from '../types/aegis';

export const CHUNK_SIZE_BYTES = 65_536; // 64 KiB canonical chunk size

export function byteLikeToHex(value: ByteLike | null | undefined): string {
  if (value === null || value === undefined) return '';
  if (typeof value === 'string') {
    return value.startsWith('0x') ? value : `0x${value}`;
  }
  if (Array.isArray(value)) {
    const hex = value.map((b) => (b & 0xff).toString(16).padStart(2, '0')).join('');
    return `0x${hex}`;
  }
  return '';
}

export function byteLikeLength(value: ByteLike | null | undefined): number {
  if (!value) return 0;
  if (Array.isArray(value)) return value.length;
  if (typeof value === 'string') {
    const clean = value.startsWith('0x') ? value.slice(2) : value;
    return Math.floor(clean.length / 2);
  }
  return 0;
}

export function truncateHash(hash: string | null | undefined, head = 10, tail = 8): string {
  if (!hash) return '—';
  if (hash.length <= head + tail + 3) return hash;
  return `${hash.slice(0, head)}…${hash.slice(-tail)}`;
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KiB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

export function formatTimestamp(unixSecs: number | null | undefined, locale: 'tr' | 'en'): string {
  if (!unixSecs) return '—';
  const ms = unixSecs > 1e12 ? unixSecs : unixSecs * 1000;
  return new Date(ms).toLocaleString(locale === 'tr' ? 'tr-TR' : 'en-US', {
    hour12: false,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function readFileAsBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const result = reader.result;
      if (typeof result !== 'string') {
        reject(new Error('FileReader did not produce a data URL string.'));
        return;
      }
      const commaIdx = result.indexOf(',');
      if (commaIdx === -1) {
        reject(new Error('Malformed data URL returned by FileReader.'));
        return;
      }
      resolve(result.slice(commaIdx + 1));
    };
    reader.onerror = () => {
      reject(reader.error ?? new Error('Failed to read file bytes.'));
    };
    reader.readAsDataURL(file);
  });
}

export function readFileAsText(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result !== 'string') {
        reject(new Error('FileReader did not produce text.'));
        return;
      }
      resolve(reader.result);
    };
    reader.onerror = () => {
      reject(reader.error ?? new Error('Failed to read text file.'));
    };
    reader.readAsText(file);
  });
}
