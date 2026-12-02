import * as React from 'react';
import { ArrowLeft, KeyRound, RefreshCw } from 'lucide-react';
import type { RecoveryVerifyResponse } from '@prisma-vault/shared';
import { useVaultSession } from '../../app/VaultSessionProvider';
import { Alert } from '../../components/ui/alert';
import { Button } from '../../components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../../components/ui/card';
import { Input } from '../../components/ui/input';
import { Textarea } from '../../components/ui/textarea';
import { PrismaVaultLogo } from '../../components/brand/PrismaVaultLogo';
import { cryptoClient } from '../../lib/crypto-client';
import { generateRecoveryCodes, type EmergencyKitPayload } from '../../lib/emergency-kit-pdf';
import { EmergencyKitModal } from './EmergencyKitModal';

export function RecoverMasterPasswordPage({ onBackToUnlock }: { onBackToUnlock: () => void }) {
  const { beginRecoveryByKey, finalizeRecoveryRotation } = useVaultSession();

  const [step, setStep] = React.useState<'verify_phrase' | 'set_password'>('verify_phrase');
  const [email, setEmail] = React.useState('');
  const [recoveryMnemonic, setRecoveryMnemonic] = React.useState('');
  const [verifyCtx, setVerifyCtx] = React.useState<RecoveryVerifyResponse | null>(null);

  const [newMasterPassword, setNewMasterPassword] = React.useState('');
  const [confirmPassword, setConfirmPassword] = React.useState('');
  const [submitting, setSubmitting] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  const [rotatedKit, setRotatedKit] = React.useState<EmergencyKitPayload | null>(null);
  const pendingCommitRef = React.useRef<(() => Promise<void>) | null>(null);

  const wordCount = React.useMemo(
    () =>
      recoveryMnemonic
        .trim()
        .split(/\s+/)
        .filter(Boolean).length,
    [recoveryMnemonic]
  );

  const handleVerifyPhrase = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const trimmedEmail = email.trim();
    if (!trimmedEmail) {
      setError('Ingresa el correo de tu bóveda.');
      return;
    }
    setSubmitting(true);
    try {
      const { valid } = await cryptoClient.validateRecoveryMnemonic(recoveryMnemonic);
      if (!valid) {
        setError('La Recovery Key debe contener exactamente 24 palabras BIP-39 con checksum válido.');
        return;
      }
      const res = await beginRecoveryByKey({
        email: trimmedEmail,
        recoveryMnemonic
      });
      setVerifyCtx(res);
      setRecoveryMnemonic('');
      setStep('set_password');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Recovery Key o correo inválido');
    } finally {
      setSubmitting(false);
    }
  };

  const handleResetPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!verifyCtx) return;
    if (newMasterPassword.length < 16) {
      setError('La nueva Master Password debe tener al menos 16 caracteres.');
      return;
    }
    if (newMasterPassword !== confirmPassword) {
      setError('Las contraseñas maestras no coinciden.');
      return;
    }

    setSubmitting(true);
    try {
      const newRecoveryCodes = generateRecoveryCodes(10);
      const res = await finalizeRecoveryRotation({
        verifyCtx,
        email: email.trim(),
        newMasterPassword,
        newRecoveryCodes
      });

      pendingCommitRef.current = res.pendingSessionCommit;
      setNewMasterPassword('');
      setConfirmPassword('');
      setRotatedKit({
        email: email.trim().toLowerCase(),
        secretKey: res.newSecretKey,
        recoveryMnemonic: res.newRecoveryMnemonic,
        recoveryKeyVersion: res.nextRkVersion,
        recoveryCodes: newRecoveryCodes,
        webauthnLabels: ['Rotación automática completada (O(1) sin re-cifrar datos)'],
        createdAtIso: new Date().toISOString(),
        vaultUrl: window.location.origin
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error re-envolviendo Vault DEK');
    } finally {
      setSubmitting(false);
    }
  };

  const handleConfirmedNewKit = async () => {
    setRotatedKit(null);
    const commit = pendingCommitRef.current;
    pendingCommitRef.current = null;
    if (commit) {
      setSubmitting(true);
      try {
        await commit();
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Error guardando nueva rotación en servidor');
      } finally {
        setSubmitting(false);
      }
    }
  };

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-background px-4 py-8 text-foreground">
      <Card className="w-full max-w-lg">
        <CardHeader>
          <div className="flex items-center justify-between gap-2">
            <CardTitle className="flex items-center gap-2 text-lg">
              <PrismaVaultLogo size={26} />
              Recuperar Bóveda con Recovery Key
            </CardTitle>
            <Button variant="ghost" size="sm" onClick={onBackToUnlock}>
              <ArrowLeft className="h-4 w-4" />
              Volver
            </Button>
          </div>
          <CardDescription>
            {step === 'verify_phrase'
              ? 'Paso 1 de 2 · Desenvuelve tu Vault DEK en RAM usando tu Recovery Key de 24 palabras sin perder datos.'
              : 'Paso 2 de 2 · Define una nueva Master Password. Tu Recovery Key previa quedará invalidada automáticamente.'}
          </CardDescription>
        </CardHeader>

        <CardContent>
          {step === 'verify_phrase' ? (
            <form onSubmit={(e) => void handleVerifyPhrase(e)} className="space-y-4">
              <div className="space-y-1.5">
                <label htmlFor="rk-email" className="text-xs font-medium">
                  Correo Electrónico de la Bóveda
                </label>
                <Input
                  id="rk-email"
                  type="email"
                  required
                  placeholder="tu@correo.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <label htmlFor="rk-phrase" className="text-xs font-medium">
                    Recovery Key (24 palabras BIP-39 separadas por espacios)
                  </label>
                  <span className="font-mono text-[11px] text-muted-foreground">
                    {wordCount}/24 palabras
                  </span>
                </div>
                <Textarea
                  id="rk-phrase"
                  rows={4}
                  required
                  autoComplete="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  className="font-mono text-xs lowercase"
                  placeholder="word1 word2 word3 ... word24"
                  value={recoveryMnemonic}
                  onChange={(e) => setRecoveryMnemonic(e.target.value)}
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
                  ? 'Derivando Argon2id y verificando Recovery Key...'
                  : 'Verificar Recovery Key'}
              </Button>
            </form>
          ) : (
            <form onSubmit={(e) => void handleResetPassword(e)} className="space-y-4">
              <Alert variant="success" className="text-xs">
                Recovery Key v{verifyCtx?.recoveryKeyVersion} verificada. Define tu nueva contraseña
                maestra para re-envolver tu <strong>Vault DEK</strong> en O(1) y emitir una nueva
                Recovery Key obligatoria.
              </Alert>

              <div className="space-y-1.5">
                <label htmlFor="rk-new-mp" className="text-xs font-medium">
                  Nueva Master Password (mínimo 16 caracteres)
                </label>
                <Input
                  id="rk-new-mp"
                  type="password"
                  required
                  minLength={16}
                  value={newMasterPassword}
                  onChange={(e) => setNewMasterPassword(e.target.value)}
                />
              </div>

              <div className="space-y-1.5">
                <label htmlFor="rk-confirm-mp" className="text-xs font-medium">
                  Confirmar Nueva Master Password
                </label>
                <Input
                  id="rk-confirm-mp"
                  type="password"
                  required
                  minLength={16}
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
                <RefreshCw className="h-4 w-4" />
                {submitting
                  ? 'Re-envolviendo DEK y rotando Recovery Key...'
                  : 'Re-envolver DEK y Generar Nueva Hoja'}
              </Button>
            </form>
          )}
        </CardContent>
      </Card>

      <EmergencyKitModal
        open={Boolean(rotatedKit)}
        kit={rotatedKit}
        requireVerification
        onClose={() => void handleConfirmedNewKit()}
        onConfirmSaved={() => void handleConfirmedNewKit()}
      />
    </div>
  );
}
