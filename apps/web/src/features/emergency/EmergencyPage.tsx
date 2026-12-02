import * as React from 'react';
import { RefreshCw, ShieldAlert, Smartphone, Trash2 } from 'lucide-react';
import type { ActiveSessionDto } from '@prisma-vault/shared';
import { useVaultSession } from '../../app/VaultSessionProvider';
import { Alert } from '../../components/ui/alert';
import { Badge } from '../../components/ui/badge';
import { Button } from '../../components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../../components/ui/card';
import { Input } from '../../components/ui/input';
import { apiClient, getApiMode } from '../../lib/api-client';
import { generateRecoveryCodes, type EmergencyKitPayload } from '../../lib/emergency-kit-pdf';
import { EmergencyKitModal } from '../auth/EmergencyKitModal';
import { TrustedContactsPanel } from './TrustedContactsPanel';

export function EmergencyPage() {
  const { accessToken, user, triggerPanicLock, rotateVaultKeys } = useVaultSession();
  const [sessions, setSessions] = React.useState<ActiveSessionDto[]>([]);
  const [keys, setKeys] = React.useState(() =>
    getApiMode() === 'demo' ? apiClient.getDemoWebauthnKeys() : []
  );
  const [newMasterPassword, setNewMasterPassword] = React.useState('');
  const [statusMessage, setStatusMessage] = React.useState<string | null>(null);
  const [rotatedKit, setRotatedKit] = React.useState<EmergencyKitPayload | null>(null);

  const loadEmergencyState = React.useCallback(async () => {
    if (!accessToken) return;
    const list = await apiClient.listSessions(accessToken);
    setSessions(list);
    if (getApiMode() === 'demo') {
      setKeys(apiClient.getDemoWebauthnKeys());
    }
  }, [accessToken]);

  React.useEffect(() => {
    void loadEmergencyState();
  }, [loadEmergencyState]);

  const handleRevokeDevice = async (credentialId?: string) => {
    if (!accessToken) return;
    const res = await apiClient.revokeDeviceAndSessions(accessToken, credentialId, true);
    setStatusMessage(
      `Contención ejecutada: ${res.revokedCredentials} credencial(es) y ${res.revokedSessions} sesión(es) revocadas.`
    );
    await loadEmergencyState();
  };

  const handleRotateSecrets = async (e: React.FormEvent) => {
    e.preventDefault();
    if (newMasterPassword.length < 16 || !user) return;
    const { newSecretKey } = await rotateVaultKeys(newMasterPassword);
    const newCodes = generateRecoveryCodes(10);
    if (getApiMode() === 'demo') {
      apiClient.rotateDemoRecoveryCodes(newCodes);
    }
    setNewMasterPassword('');
    setRotatedKit({
      email: user.email,
      secretKey: newSecretKey,
      recoveryMnemonic:
        'Para rotar también tu Recovery Key BIP-39 usa el flujo Recuperar con Recovery Key desde el inicio de sesión.',
      recoveryKeyVersion: 1,
      recoveryCodes: newCodes,
      webauthnLabels: keys.map((k) => k.deviceLabel),
      createdAtIso: new Date().toISOString(),
      vaultUrl: window.location.origin
    });
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Protocolo de Emergencia por Robo</h1>
          <p className="text-sm text-muted-foreground">
            Contención inmediata ante robo físico de teléfono o laptop desde un navegador limpio.
          </p>
        </div>
        <Button variant="destructive" onClick={() => void triggerPanicLock()}>
          <ShieldAlert className="h-4 w-4" />
          Activar Panic Lock Global
        </Button>
      </div>

      {statusMessage ? (
        <Alert variant="success" className="text-xs">
          {statusMessage}
        </Alert>
      ) : null}

      <div className="grid gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">1. Sesiones Activas y Dispositivos</CardTitle>
            <CardDescription>
              Expulsa cualquier teléfono o laptop robada revocando sus familias de Refresh Tokens en
              Redis.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {sessions.map((s) => (
              <div
                key={s.id}
                className="flex items-center justify-between gap-3 rounded-lg border border-border bg-surface-elevated p-3 text-xs"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="truncate font-semibold">{s.userAgentSummary}</span>
                    {s.isCurrent ? <Badge variant="success">Actual</Badge> : <Badge variant="warning">Remota</Badge>}
                  </div>
                  <p className="mt-0.5 font-mono text-[11px] text-muted-foreground">
                    IP: {s.ipAddress ?? 'N/A'} · Expira: {new Date(s.expiresAt).toLocaleDateString()}
                  </p>
                </div>
              </div>
            ))}
            <Button
              variant="destructive"
              size="sm"
              className="w-full"
              onClick={() => void handleRevokeDevice(undefined)}
            >
              Revocar Todas las Demás Sesiones Ahora
            </Button>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">2. Revocar Llave / Dispositivo Comprometido</CardTitle>
            <CardDescription>
              Invalida de inmediato la credencial WebAuthn vinculada al dispositivo sustraído.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {keys.map((k) => (
              <div
                key={k.id}
                className="flex items-center justify-between gap-2 rounded-lg border border-border bg-surface-elevated p-3 text-xs"
              >
                <div className="flex items-center gap-2.5">
                  <Smartphone className="h-4 w-4 text-accent" />
                  <div>
                    <p className="font-semibold">{k.deviceLabel}</p>
                    <p className="font-mono text-[11px] text-muted-foreground">{k.credentialId}</p>
                  </div>
                </div>
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => void handleRevokeDevice(k.credentialId)}
                >
                  <Trash2 className="h-3.5 w-3.5 text-destructive" />
                  Revocar
                </Button>
              </div>
            ))}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">
            3. Rotación Preventiva en O(1) de Master Password + Secret Key
          </CardTitle>
          <CardDescription>
            Re-envuelve tu Vault DEK con una nueva KEK y emite una nueva Hoja de Emergencia sin
            tener que re-cifrar archivos de 50 MB.
          </CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={(e) => void handleRotateSecrets(e)} className="flex flex-col gap-3 sm:flex-row">
            <Input
              type="password"
              required
              minLength={16}
              placeholder="Nueva Master Password (>= 16 caracteres)"
              value={newMasterPassword}
              onChange={(e) => setNewMasterPassword(e.target.value)}
            />
            <Button type="submit" className="shrink-0">
              <RefreshCw className="h-4 w-4" />
              Rotar Secretos y Generar Kit
            </Button>
          </form>
        </CardContent>
      </Card>

      <TrustedContactsPanel />

      <EmergencyKitModal
        open={Boolean(rotatedKit)}
        kit={rotatedKit}
        onClose={() => setRotatedKit(null)}
        onConfirmSaved={() => setRotatedKit(null)}
      />
    </div>
  );
}
