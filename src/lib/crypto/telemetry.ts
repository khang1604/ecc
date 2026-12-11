import type { TelemetryRecord } from '@/lib/crypto/types';

function escapeCsvCell(value: string | number): string {
  const raw = String(value);
  const formulaSafe = /^[=+\-@]/.test(raw) ? `'${raw}` : raw;
  return `"${formulaSafe.replace(/"/g, '""')}"`;
}

export function buildTelemetryCsv(records: readonly TelemetryRecord[]): string {
  const headers = [
    'timestamp',
    'msg_id',
    'direction',
    'cipher_suite',
    'curve_label',
    'plaintext_bytes',
    'ciphertext_bytes',
    'ecdh_ms',
    'aead_ms',
    'signature_ms',
    'total_ms',
  ];
  const rows = records.map((row) =>
    [
      row.timestamp,
      row.msgId,
      row.direction,
      row.suite,
      row.curveLabel,
      row.plaintextBytes,
      row.ciphertextBytes,
      row.ecdhMs.toFixed(3),
      row.aeadMs.toFixed(3),
      row.signatureMs.toFixed(3),
      row.totalMs.toFixed(3),
    ]
      .map(escapeCsvCell)
      .join(','),
  );
  return [headers.join(','), ...rows].join('\n');
}

export function buildTelemetryJson(records: readonly TelemetryRecord[]): string {
  return JSON.stringify(
    {
      exportedAt: new Date().toISOString(),
      count: records.length,
      records,
    },
    null,
    2,
  );
}

export function triggerFileDownload(filename: string, content: string, mimeType: string): void {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
