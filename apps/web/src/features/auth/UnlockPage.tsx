import * as React from 'react';
import { AlertTriangle, CheckCircle2, KeyRound, Lock, ShieldCheck, Sparkles } from 'lucide-react';
import { useTheme } from '../../app/ThemeProvider';
import { useVaultSession } from '../../app/VaultSessionProvider';
import { Alert } from '../../components/ui/alert';
import { Badge } from '../../components/ui/badge';
import { Button } from '../../components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../../components/ui/card';
import { Input } from '../../components/ui/input';
import { TabsList } from '../../components/ui/tabs';
import { DEMO_ACCOUNT, ensureDemoVaultSeeded, getApiMode } from '../../lib/api-client';
import { cryptoClient } from '../../lib/crypto-client';

function formatSecretKeyInput(raw: string): string {
  const clean = raw.toUpperCase().replace(/[^0-9A-Z]/g, '');
  const body = clean.startsWith('PV1') ? clean.slice(3) : clean;
  const trimmed = body.slice(0, 28);
  const groups: string[] = [];
  for (let i = 0; i < trimmed.length; i += 7) {
    groups.push(trimmed.slice(i, i + 7));
  }
  return groups.length > 0 ? `PV1-${groups.join('-')}` : '';
}

export function UnlockPage({
  onGoRegister,
  onGoRecover
}: {
  onGoRegister: () => void;
  onGoRecover: () => void;
}) {
  const { theme, toggleTheme } = useTheme();
  const { unlockWithCredentials, status, lastError } = useVaultSession();

  const [email, setEmail] = React.useState('');
  const [masterPassword, setMasterPassword] = React.useState('');
  const [secretKey, setSecretKey] = React.useState('');
  const [skValid, setSkValid] = React.useState<boolean | null>(null);
  const [secondFactorMethod, setSecondFactorMethod] = React.useState<
    'webauthn' | 'recovery_code' | 'totp'
  >('webauthn');
  const [secondFactorCode, setSecondFactorCode] = React.useState('');
  const [demoSecretKey, setDemoSecretKey] = React.useState<string>('');
  const [formError, setFormError] = React.useState<string | null>(null);

  React.useEffect(() => {
    if (getApiMode() === 'demo') {
      void ensureDemoVaultSeeded().then((res) => setDemoSecretKey(res.secretKey));
    }
  }, []);

  React.useEffect(() => {
    const clean = secretKey.replace(/[\s-]/g, '');
    if (clean.length < 31) {
      setSkValid(null);
      return;
    }
    let cancelled = false;
    void cryptoClient.validateSecretKey(secretKey).then(({ valid }) => {
      if (!cancelled) setSkValid(valid);
    });
    return () => {
      cancelled = true;
    };
  }, [secretKey]);

  const handleFillDemo = () => {
    setEmail(DEMO_ACCOUNT.email);
    setMasterPassword(DEMO_ACCOUNT.masterPassword);
    setSecretKey(demoSecretKey);
    if (secondFactorMethod === 'recovery_code') {
      setSecondFactorCode(DEMO_ACCOUNT.recoveryCode);
    }
    setFormError(null);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    if (!email.trim() || masterPassword.length < 16) {
      setFormError('Ingresa tu correo y Master Password (>= 16 caracteres).');
      return;
    }
    if (skValid === false) {
      setFormError('El checksum de 12 bits de tu Secret Key es inválido. Verifica cada carácter.');
      return;
    }
    try {
      await unlockWithCredentials({
        email: email.trim(),
        masterPassword,
        secretKey,
        secondFactorMethod,
        secondFactorCode: secondFactorCode.trim()
      });
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Error al iniciar sesión');
    }
  };

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-background px-4 py-8 text-foreground">
      <div className="mb-4 flex w-full max-w-lg items-center justify-between">
        <div className="flex items-center gap-2">
          <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-accent text-accent-foreground">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <h1 className="text-lg font-bold tracking-tight">Prisma Vault</h1>
            <p className="text-xs text-muted-foreground">Bóveda Zero-Knowledge</p>
          </div>
        </div>
        <Button variant="outline" size="sm" onClick={toggleTheme}>
          {theme === 'dark' ? 'Modo Claro' : 'Modo Oscuro'}
        </Button>
      </div>

      <Card className="w-full max-w-lg">
        <CardHeader>
          <div className="flex items-center justify-between">
            <CardTitle>Desbloqueo Maestro</CardTitle>
            <Badge variant={getApiMode() === 'live' ? 'success' : 'default'}>
              {getApiMode() === 'live' ? 'Live TLS' : 'Modo Demo (Crypto Real)'}
            </Badge>
          </div>
          <CardDescription>
            Acceso universal desde navegador limpio mediante Dual-Secret (sin SMS).
          </CardDescription>
        </CardHeader>

        <CardContent className="space-y-4">
          <Alert variant="info" className="flex items-start gap-2.5 text-xs">
            <Lock className="mt-0.5 h-4 w-4 shrink-0 text-accent" />
            <div>
              <strong>Verificación de navegador limpio:</strong> Confirma la URL oficial antes de
              teclear tu <em>Master Password</em> y <em>Secret Key</em>. Ningún secreto sale en claro
              del Web Worker.
            </div>
          </Alert>

          {getApiMode() === 'demo' && demoSecretKey ? (
            <div className="rounded-lg border border-accent/30 bg-surface-elevated p-3 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-accent">
                  Entorno Demo Cifrado en RAM (Argon2id + XChaCha20-Poly1305)
                </span>
                <Button size="sm" variant="secondary" onClick={handleFillDemo}>
                  <Sparkles className="h-3.5 w-3.5" />
                  Autocompletar Demo
                </Button>
              </div>
              <p className="mt-1.5 font-mono text-[11px] text-muted-foreground break-all">
                SK generada en esta sesión: {demoSecretKey}
              </p>
            </div>
          ) : null}

          <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="unlock-email" className="text-xs font-medium">
                Correo Electrónico
              </label>
              <Input
                id="unlock-email"
                type="email"
                autoComplete="username"
                placeholder="tu@correo.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                required
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="unlock-mp" className="text-xs font-medium">
                Master Password (mínimo 16 caracteres)
              </label>
              <Input
                id="unlock-mp"
                type="password"
                autoComplete="current-password"
                placeholder="Passphrase memorizada >= 16 chars"
                value={masterPassword}
                onChange={(e) => setMasterPassword(e.target.value)}
                required
              />
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <label htmlFor="unlock-sk" className="text-xs font-medium">
                  Secret Key (Hoja de Emergencia)
                </label>
                {skValid === true ? (
                  <span className="inline-flex items-center gap-1 text-xs text-success">
                    <CheckCircle2 className="h-3.5 w-3.5" /> Checksum OK
                  </span>
                ) : skValid === false ? (
                  <span className="inline-flex items-center gap-1 text-xs text-destructive">
                    <AlertTriangle className="h-3.5 w-3.5" /> Checksum inválido
                  </span>
                ) : null}
              </div>
              <Input
                id="unlock-sk"
                type="text"
                className="font-mono text-xs tracking-wider uppercase"
                placeholder="PV1-XXXXXXX-XXXXXXX-XXXXXXX-XXXXXXX"
                value={secretKey}
                onChange={(e) => setSecretKey(formatSecretKeyInput(e.target.value))}
                required
              />
            </div>

            <div className="space-y-2">
              <p className="text-xs font-medium">Segundo Factor (SMS Prohibido)</p>
              <TabsList
                value={secondFactorMethod}
                onChange={setSecondFactorMethod}
                tabs={[
                  { value: 'webauthn', label: 'Llave FIDO2 / WebAuthn' },
                  { value: 'recovery_code', label: 'Código Emergencia (Robo)' },
                  { value: 'totp', label: 'TOTP RFC 6238' }
                ]}
              />

              {secondFactorMethod === 'recovery_code' ? (
                <div className="space-y-1 pt-1">
                  <Input
                    aria-label="Código de recuperación offline"
                    className="font-mono text-xs uppercase"
                    placeholder="Ej. 7K9M-2P4X-8Q3R-5W6N"
                    value={secondFactorCode}
                    onChange={(e) => setSecondFactorCode(e.target.value)}
                  />
                  <p className="text-[11px] text-muted-foreground">
                    Usa un código de un solo uso de tu Hoja de Emergencia si perdiste tu teléfono o
                    llave física.
                  </p>
                </div>
              ) : null}

              {secondFactorMethod === 'totp' ? (
                <Input
                  aria-label="Código TOTP de 6 dígitos"
                  className="font-mono tracking-widest"
                  placeholder="000000"
                  maxLength={6}
                  value={secondFactorCode}
                  onChange={(e) => setSecondFactorCode(e.target.value)}
                />
              ) : null}
            </div>

            {status === 'unlocking' ? (
              <Alert variant="info" aria-live="polite" className="text-xs">
                Ejecutando <strong>Argon2id (64 MiB, t=3, p=1)</strong> +{' '}
                <strong>HKDF-SHA-256</strong> dentro del Web Worker aislado...
              </Alert>
            ) : null}

            {formError || lastError ? (
              <Alert variant="destructive" role="alert" className="text-xs">
                {formError ?? lastError}
              </Alert>
            ) : null}

            <Button type="submit" className="w-full" disabled={status === 'unlocking'}>
              <KeyRound className="h-4 w-4" />
              {status === 'unlocking' ? 'Derivando llaves en Worker...' : 'Desbloquear Bóveda'}
            </Button>
          </form>

          <div className="space-y-2 border-t border-border pt-3 text-center text-xs text-muted-foreground">
            <div>
              ¿Olvidaste tu Master Password?{' '}
              <button
                type="button"
                onClick={onGoRecover}
                className="font-semibold text-accent hover:underline cursor-pointer"
              >
                Recuperar con Recovery Key (24 palabras)
              </button>
            </div>
            <div>
              ¿Primera vez en Prisma Vault?{' '}
              <button
                type="button"
                onClick={onGoRegister}
                className="font-semibold text-accent hover:underline cursor-pointer"
              >
                Crear bóveda Dual-Secret
              </button>
            </div>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
