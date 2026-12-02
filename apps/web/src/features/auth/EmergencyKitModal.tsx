import * as React from 'react';
import { Printer, ShieldAlert } from 'lucide-react';
import { Alert } from '../../components/ui/alert';
import { Button } from '../../components/ui/button';
import { Dialog } from '../../components/ui/dialog';
import { Switch } from '../../components/ui/switch';
import { PrismaVaultLogo } from '../../components/brand/PrismaVaultLogo';
import {
  triggerOfflineEmergencyKitPrint,
  type EmergencyKitPayload
} from '../../lib/emergency-kit-pdf';
import { RecoveryKeyVerifyStep } from './RecoveryKeyVerifyStep';

export function EmergencyKitModal({
  open,
  onClose,
  kit,
  onConfirmSaved,
  requireVerification = false
}: {
  open: boolean;
  onClose: () => void;
  kit: EmergencyKitPayload | null;
  onConfirmSaved?: () => void;
  requireVerification?: boolean;
}) {
  const [blankRecoveryOnPrint, setBlankRecoveryOnPrint] = React.useState(false);

  if (!kit) return null;

  const mnemonicWords = kit.recoveryMnemonic.trim().split(/\s+/).filter(Boolean);

  return (
    <Dialog
      open={open}
      onClose={onClose}
      dismissible={!requireVerification}
      title="Hoja de Emergencia Física (Emergency Kit)"
      description="Generada 100 % en tu navegador sin llamadas de red. Imprímela o guárdala en un USB cifrado offline."
      className="max-w-3xl"
    >
      <div className="no-print mb-3 flex items-center justify-between gap-3 rounded-lg border border-border bg-surface-elevated p-3 text-xs">
        <div>
          <p className="font-semibold">Imprimir Recovery Key en blanco (para escribir a mano)</p>
          <p className="text-muted-foreground">
            Oculta las 24 palabras en la impresión/PDF para evitar copias en memoria de impresoras.
          </p>
        </div>
        <Switch
          id="toggle-blank-print"
          label="Imprimir Recovery Key en blanco"
          checked={blankRecoveryOnPrint}
          onCheckedChange={setBlankRecoveryOnPrint}
        />
      </div>

      <div className="print-only-sheet space-y-4 rounded-lg border border-border bg-surface-elevated p-5 text-sm">
        <div className="flex items-center justify-between border-b border-border pb-3">
          <div className="flex items-center gap-2.5">
            <PrismaVaultLogo size={30} variant="monochrome" />
            <div>
              <h3 className="text-base font-bold">PRISMA VAULT · EMERGENCY KIT</h3>
              <p className="text-xs text-muted-foreground">
                Emitido: {kit.createdAtIso} · Recovery Key v{kit.recoveryKeyVersion}
              </p>
            </div>
          </div>
          <span className="rounded border border-border px-2 py-0.5 font-mono text-xs">
            ZERO-KNOWLEDGE
          </span>
        </div>

        <div className="grid gap-3 sm:grid-cols-2">
          <div>
            <p className="text-xs font-semibold uppercase text-muted-foreground">Cuenta</p>
            <p className="font-mono text-xs break-all">{kit.email}</p>
          </div>
          <div>
            <p className="text-xs font-semibold uppercase text-muted-foreground">URL Oficial</p>
            <p className="font-mono text-xs break-all">{kit.vaultUrl}</p>
          </div>
        </div>

        <div className="rounded-lg border border-accent/40 bg-surface p-3">
          <p className="text-xs font-semibold uppercase text-accent">
            Secret Key (128-bit + 12-bit Checksum Base32 Crockford)
          </p>
          <p className="mt-1 font-mono text-sm font-bold tracking-wider break-all">
            {kit.secretKey}
          </p>
        </div>

        <div className="rounded-lg border border-border bg-surface p-3">
          <p className="mb-2 text-xs font-semibold uppercase text-accent">
            Recovery Key BIP-39 (24 Palabras · Recupera la bóveda si olvidas Master Password)
          </p>

          <div
            className={`grid grid-cols-2 gap-1.5 font-mono text-xs sm:grid-cols-4 ${
              blankRecoveryOnPrint ? 'print-blank-hide' : ''
            }`}
          >
            {mnemonicWords.map((word, idx) => (
              <div
                key={`${idx + 1}-${word}`}
                className="rounded border border-border bg-surface-elevated px-2 py-1"
              >
                <span className="text-muted-foreground">{String(idx + 1).padStart(2, '0')}.</span>{' '}
                {word}
              </div>
            ))}
          </div>

          {blankRecoveryOnPrint ? (
            <div className="print-blank-show hidden grid-cols-2 gap-2 font-mono text-xs sm:grid-cols-4">
              {mnemonicWords.map((_, idx) => (
                <div
                  key={`blank-${idx + 1}`}
                  className="rounded border border-dashed border-border px-2 py-2"
                >
                  {String(idx + 1).padStart(2, '0')}. ________________
                </div>
              ))}
            </div>
          ) : null}
        </div>

        <div className="rounded-lg border border-dashed border-border bg-surface p-3">
          <p className="text-xs font-semibold uppercase text-muted-foreground">
            Espacio Manuscrito para Pista de Master Password (No escribir la clave completa aquí)
          </p>
          <div className="mt-4 border-b border-border" />
        </div>

        <div>
          <p className="mb-2 text-xs font-semibold uppercase text-muted-foreground">
            10 Códigos de Recuperación 2FA (Un Solo Uso · Tachar al Usar)
          </p>
          <div className="grid grid-cols-2 gap-2 font-mono text-xs">
            {kit.recoveryCodes.map((code, i) => (
              <div key={code} className="rounded border border-border bg-surface px-2.5 py-1.5">
                {String(i + 1).padStart(2, '0')}. {code}
              </div>
            ))}
          </div>
        </div>

        {kit.webauthnLabels.length > 0 ? (
          <div>
            <p className="text-xs font-semibold uppercase text-muted-foreground">
              Llaves FIDO2 / WebAuthn Registradas
            </p>
            <p className="mt-1 text-xs">{kit.webauthnLabels.join(' · ')}</p>
          </div>
        ) : null}
      </div>

      <Alert variant="warning" className="no-print mt-4 flex items-start gap-2 text-xs">
        <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-warning" />
        <span>
          El servidor nunca almacena tu <strong>Secret Key</strong>, tu{' '}
          <strong>Recovery Key</strong> ni tu <strong>Master Password</strong>.
        </span>
      </Alert>

      <div className="no-print mt-4 flex flex-wrap justify-end gap-2">
        <Button variant="outline" onClick={triggerOfflineEmergencyKitPrint}>
          <Printer className="h-4 w-4" />
          Imprimir / Guardar PDF Offline
        </Button>
        {!requireVerification && onConfirmSaved ? (
          <Button onClick={onConfirmSaved}>Ya resguardé mi Hoja de Emergencia</Button>
        ) : null}
        {!requireVerification && !onConfirmSaved ? (
          <Button onClick={onClose}>Cerrar</Button>
        ) : null}
      </div>

      {requireVerification && onConfirmSaved ? (
        <RecoveryKeyVerifyStep
          recoveryMnemonic={kit.recoveryMnemonic}
          onVerified={onConfirmSaved}
        />
      ) : null}
    </Dialog>
  );
}
