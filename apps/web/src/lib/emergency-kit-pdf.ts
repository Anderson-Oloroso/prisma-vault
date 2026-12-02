const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const PASSWORD_CHARSET =
  'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*-_=+?';

export function generateRecoveryCodes(count: number = 10): string[] {
  const codes: string[] = [];
  for (let i = 0; i < count; i += 1) {
    // 16 Crockford chars = 80 bits of entropy per code
    const raw = new Uint8Array(16);
    crypto.getRandomValues(raw);
    let chars = '';
    for (let j = 0; j < 16; j += 1) {
      chars += CROCKFORD[(raw[j] ?? 0) % CROCKFORD.length] ?? '0';
    }
    codes.push(`${chars.slice(0, 4)}-${chars.slice(4, 8)}-${chars.slice(8, 12)}-${chars.slice(12, 16)}`);
    raw.fill(0);
  }
  return codes;
}

export function generateStrongPassword(length: number = 22): string {
  const buf = new Uint32Array(length);
  crypto.getRandomValues(buf);
  let out = '';
  for (let i = 0; i < length; i += 1) {
    out += PASSWORD_CHARSET[(buf[i] ?? 0) % PASSWORD_CHARSET.length] ?? 'A';
  }
  buf.fill(0);
  return out;
}

export interface EmergencyKitPayload {
  email: string;
  secretKey: string;
  recoveryMnemonic: string;
  recoveryKeyVersion: number;
  recoveryCodes: string[];
  webauthnLabels: string[];
  createdAtIso: string;
  vaultUrl: string;
}

export function triggerOfflineEmergencyKitPrint(): void {
  // 100% local offline print/PDF rendering — zero network calls
  window.print();
}
