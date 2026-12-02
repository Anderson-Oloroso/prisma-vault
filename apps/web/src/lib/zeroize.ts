export function zeroizeBytes(buf: Uint8Array | null | undefined): void {
  if (buf && buf.byteLength > 0) {
    buf.fill(0);
  }
}

let clipboardTimer: ReturnType<typeof setTimeout> | null = null;

export async function copySecretWithAutoClear(
  value: string,
  clearAfterMs: number = 30_000
): Promise<void> {
  await navigator.clipboard.writeText(value);
  if (clipboardTimer) {
    clearTimeout(clipboardTimer);
  }
  clipboardTimer = setTimeout(() => {
    void navigator.clipboard.writeText('').catch(() => undefined);
  }, clearAfterMs);
}
