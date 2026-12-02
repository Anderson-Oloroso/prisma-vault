import * as React from 'react';
import { ArrowLeft, KeyRound } from 'lucide-react';
import { useVaultSession } from '../../app/VaultSessionProvider';
import { Alert } from '../../components/ui/alert';
import { Button } from '../../components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../../components/ui/card';
import { Input } from '../../components/ui/input';
import { PrismaVaultLogo } from '../../components/brand/PrismaVaultLogo';
import { generateRecoveryCodes, type EmergencyKitPayload } from '../../lib/emergency-kit-pdf';
import { EmergencyKitModal } from './EmergencyKitModal';

export function RegisterPage({ onBackToUnlock }: { onBackToUnlock: () => void }) {
  const { registerAccount, completeOnboardingSession } = useVaultSession();

  const [email, setEmail] = React.useState('');
  const [masterPassword, setMasterPassword] = React.useState('');
  const [confirmPassword, setConfirmPassword] = React.useState('');
  const [submitting, setSubmitting] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [kit, setKit] = React.useState<EmergencyKitPayload | null>(null);

  const strengthScore = React.useMemo(() => {
    let score = 0;
    if (masterPassword.length >= 16) score += 1;
    if (masterPassword.length >= 22) score += 1;
    if (/[A-Z]/.test(masterPassword) && /[a-z]/.test(masterPassword)) score += 1;
    if (/[0-9]/.test(masterPassword) && /[^A-Za-z0-9]/.test(masterPassword)) score += 1;
    return score;
  }, [masterPassword]);

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (masterPassword.length < 16) {
      setError('La Master Password debe tener al menos 16 caracteres.');
      return;
    }
    if (masterPassword !== confirmPassword) {
      setError('Las contraseñas maestras no coinciden.');
      return;
    }

    setSubmitting(true);
    try {
      const recoveryCodes = generateRecoveryCodes(10);
      const { secretKey, recoveryMnemonic, recoveryKeyVersion } = await registerAccount({
        email: email.trim(),
        masterPassword,
        recoveryCodes
      });

      setKit({
        email: email.trim().toLowerCase(),
        secretKey,
        recoveryMnemonic,
        recoveryKeyVersion,
        recoveryCodes,
        webauthnLabels: ['Pendiente: registrar >= 2 llaves FIDO2 en Seguridad'],
        createdAtIso: new Date().toISOString(),
        vaultUrl: window.location.origin
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error creando cuenta Zero-Knowledge');
    } finally {
      setSubmitting(false);
    }
  };

  const handleConfirmKit = async () => {
    setKit(null);
    await completeOnboardingSession();
  };

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-background px-4 py-8">
      <Card className="w-full max-w-lg">
        <CardHeader>
          <div className="flex items-center justify-between">
            <CardTitle className="flex items-center gap-2">
              <PrismaVaultLogo size={26} />
              Nueva Bóveda Dual-Secret
            </CardTitle>
            <Button variant="ghost" size="sm" onClick={onBackToUnlock}>
              <ArrowLeft className="h-4 w-4" />
              Volver
            </Button>
          </div>
          <CardDescription>
            El navegador generará tu Secret Key (128 bits + checksum) y tu Vault DEK dentro del Web
            Worker.
          </CardDescription>
        </CardHeader>

        <CardContent>
          <form onSubmit={(e) => void handleRegister(e)} className="space-y-4">
            <div className="space-y-1.5">
              <label htmlFor="reg-email" className="text-xs font-medium">
                Correo Electrónico
              </label>
              <Input
                id="reg-email"
                type="email"
                required
                placeholder="tu@correo.com"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="reg-mp" className="text-xs font-medium">
                Master Password (mínimo 16 caracteres)
              </label>
              <Input
                id="reg-mp"
                type="password"
                required
                placeholder="Frase maestra larga y memorable"
                value={masterPassword}
                onChange={(e) => setMasterPassword(e.target.value)}
              />
              <div className="flex items-center gap-2 pt-1">
                <div className="grid flex-1 grid-cols-4 gap-1">
                  {[1, 2, 3, 4].map((step) => (
                    <div
                      key={step}
                      className={`h-1.5 rounded-full ${
                        strengthScore >= step ? 'bg-success' : 'bg-muted'
                      }`}
                    />
                  ))}
                </div>
                <span className="text-[11px] text-muted-foreground">
                  {masterPassword.length}/16+ chars
                </span>
              </div>
            </div>

            <div className="space-y-1.5">
              <label htmlFor="reg-mp2" className="text-xs font-medium">
                Confirmar Master Password
              </label>
              <Input
                id="reg-mp2"
                type="password"
                required
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
              />
            </div>

            {error ? (
              <Alert variant="destructive" role="alert" className="text-xs">
                {error}
              </Alert>
            ) : null}

            <Button type="submit" className="w-full" disabled={submitting}>
              <KeyRound className="h-4 w-4" />
              {submitting
                ? 'Generando Secret Key + Argon2id en Worker...'
                : 'Generar Bóveda y Hoja de Emergencia'}
            </Button>
          </form>
        </CardContent>
      </Card>

      <EmergencyKitModal
        open={Boolean(kit)}
        kit={kit}
        requireVerification
        onClose={() => void handleConfirmKit()}
        onConfirmSaved={() => void handleConfirmKit()}
      />
    </div>
  );
}
