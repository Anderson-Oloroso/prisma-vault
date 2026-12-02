import * as React from 'react';
import * as OTPAuth from 'otpauth';
import { Copy, Check } from 'lucide-react';
import { Button } from '../../components/ui/button';
import { copySecretWithAutoClear } from '../../lib/zeroize';

export function LiveTotpWidget({
  secret,
  issuer = 'Prisma Vault',
  periodSeconds = 30,
  digits = 6
}: {
  secret: string;
  issuer?: string;
  periodSeconds?: number;
  digits?: 6 | 8;
}) {
  const [tick, setTick] = React.useState(() => Math.floor(Date.now() / 1000));
  const [copied, setCopied] = React.useState(false);

  React.useEffect(() => {
    const id = window.setInterval(() => {
      setTick(Math.floor(Date.now() / 1000));
    }, 1000);
    return () => window.clearInterval(id);
  }, []);

  const { code, remaining } = React.useMemo(() => {
    try {
      const clean = secret.replace(/\s+/g, '').toUpperCase();
      const totp = new OTPAuth.TOTP({
        issuer,
        algorithm: 'SHA1',
        digits,
        period: periodSeconds,
        secret: OTPAuth.Secret.fromBase32(clean)
      });
      const token = totp.generate({ timestamp: tick * 1000 });
      const rem = periodSeconds - (tick % periodSeconds);
      return { code: token, remaining: rem };
    } catch {
      return { code: '------', remaining: periodSeconds };
    }
  }, [secret, issuer, periodSeconds, digits, tick]);

  const handleCopy = async () => {
    await copySecretWithAutoClear(code);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1500);
  };

  const pct = Math.round((remaining / periodSeconds) * 100);

  return (
    <div className="rounded-lg border border-accent/30 bg-surface-elevated p-3">
      <div className="flex items-center justify-between gap-3">
        <div>
          <p className="text-[11px] font-semibold uppercase text-muted-foreground">
            Código 2FA TOTP en Vivo (RFC 6238)
          </p>
          <p className="mt-1 font-mono text-2xl font-bold tracking-[0.2em] text-accent">
            {code.slice(0, 3)} {code.slice(3)}
          </p>
        </div>
        <div className="flex items-center gap-2">
          <span className="font-mono text-xs text-muted-foreground">{remaining}s</span>
          <Button size="sm" variant="outline" onClick={() => void handleCopy()}>
            {copied ? <Check className="h-3.5 w-3.5 text-success" /> : <Copy className="h-3.5 w-3.5" />}
            {copied ? 'Copiado' : 'Copiar'}
          </Button>
        </div>
      </div>
      <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-muted">
        <div
          className="h-full bg-accent transition-all duration-1000"
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  );
}
