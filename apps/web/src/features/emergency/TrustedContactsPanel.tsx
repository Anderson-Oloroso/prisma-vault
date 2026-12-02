import * as React from 'react';
import { Clock, Eye, KeyRound, ShieldAlert, UserCheck, UserPlus, XCircle } from 'lucide-react';
import type {
  DecryptedVaultSecretPayload,
  LookupTrustedContactResponse,
  TrustedGrantDto
} from '@prisma-vault/shared';
import { useVaultSession } from '../../app/VaultSessionProvider';
import { Alert } from '../../components/ui/alert';
import { Badge } from '../../components/ui/badge';
import { Button } from '../../components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../../components/ui/card';
import { Input } from '../../components/ui/input';
import { apiClient } from '../../lib/api-client';
import { cryptoClient } from '../../lib/crypto-client';

export function TrustedContactsPanel() {
  const {
    accessToken,
    user,
    pubkeyFingerprintSas,
    hasX25519Keys,
    initializeX25519Keys
  } = useVaultSession();

  const [asOwner, setAsOwner] = React.useState<TrustedGrantDto[]>([]);
  const [asContact, setAsContact] = React.useState<TrustedGrantDto[]>([]);
  const [contactEmail, setContactEmail] = React.useState('');
  const [lookupResult, setLookupResult] = React.useState<LookupTrustedContactResponse | null>(null);
  const [sasVerified, setSasVerified] = React.useState(false);
  const [waitPeriodHours, setWaitPeriodHours] = React.useState<48 | 168 | 336>(168);

  const [claimedTitle, setClaimedTitle] = React.useState<string | null>(null);
  const [claimedItems, setClaimedItems] = React.useState<
    Array<{ id: string; data: DecryptedVaultSecretPayload }>
  >([]);
  const [busy, setBusy] = React.useState(false);
  const [feedback, setFeedback] = React.useState<string | null>(null);
  const [error, setError] = React.useState<string | null>(null);

  const refreshGrants = React.useCallback(async () => {
    if (!accessToken) return;
    const res = await apiClient.listEmergencyGrants(accessToken);
    setAsOwner(res.asOwner);
    setAsContact(res.asContact);
  }, [accessToken]);

  React.useEffect(() => {
    void refreshGrants().catch(() => undefined);
  }, [refreshGrants]);

  const handleInitX25519 = async () => {
    setError(null);
    setBusy(true);
    try {
      const sas = await initializeX25519Keys();
      setFeedback(`Par asimétrico X25519 inicializado. Tu SAS: ${sas}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error inicializando X25519');
    } finally {
      setBusy(false);
    }
  };

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!accessToken || !contactEmail.trim()) return;
    setError(null);
    setFeedback(null);
    setSasVerified(false);
    setBusy(true);
    try {
      const found = await apiClient.lookupTrustedContact(accessToken, contactEmail.trim());
      setLookupResult(found);
    } catch (err) {
      setLookupResult(null);
      setError(err instanceof Error ? err.message : 'Contacto no encontrado o sin llave X25519');
    } finally {
      setBusy(false);
    }
  };

  const handleCreateGrant = async () => {
    if (!accessToken || !user || !lookupResult || !sasVerified) return;
    setError(null);
    setBusy(true);
    try {
      const sealed = await cryptoClient.sealDekForTrustedContact({
        contactPublicKeyB64: lookupResult.publicKeyX25519,
        ownerEmail: user.email,
        contactEmail: lookupResult.email,
        waitPeriodHours
      });
      await apiClient.createEmergencyGrant(accessToken, {
        contactEmail: lookupResult.email,
        pubkeyFingerprintSha256: lookupResult.pubkeyFingerprintSha256,
        encryptedGrantDek: sealed.encryptedGrantDekB64,
        ephemeralPublicKey: sealed.ephemeralPublicKeyB64,
        grantNonce: sealed.grantNonceB64,
        waitPeriodHours
      });
      setLookupResult(null);
      setContactEmail('');
      setSasVerified(false);
      setFeedback('Contacto de Confianza autorizado con sobre X25519 sellado.');
      await refreshGrants();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error creando acceso de emergencia');
    } finally {
      setBusy(false);
    }
  };

  const handleRequestAccess = async (grantId: string) => {
    if (!accessToken) return;
    setError(null);
    setBusy(true);
    try {
      await apiClient.requestEmergencyAccess(accessToken, grantId);
      setFeedback('Solicitud enviada. El propietario fue alertado y comenzó la cuenta regresiva.');
      await refreshGrants();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error solicitando acceso');
    } finally {
      setBusy(false);
    }
  };

  const handleRejectGrant = async (grantId: string) => {
    if (!accessToken) return;
    setError(null);
    setBusy(true);
    try {
      await apiClient.rejectEmergencyAccess(accessToken, grantId);
      setFeedback('Solicitud rechazada y sobre X25519 purgado instantáneamente.');
      await refreshGrants();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error rechazando solicitud');
    } finally {
      setBusy(false);
    }
  };

  const handleClaimGrant = async (grant: TrustedGrantDto) => {
    if (!accessToken || !user) return;
    setError(null);
    setBusy(true);
    try {
      const claimed = await apiClient.claimEmergencyAccess(accessToken, grant.id);
      const opened = await cryptoClient.openTrustedGrantAndDecryptItems({
        ephemeralPublicKeyB64: claimed.ephemeralPublicKey,
        grantNonceB64: claimed.grantNonce,
        encryptedGrantDekB64: claimed.encryptedGrantDek,
        ownerEmail: grant.ownerEmail,
        contactEmail: user.email,
        waitPeriodHours: grant.waitPeriodHours,
        encryptedItems: claimed.ownerVaultItems as never[]
      });
      setClaimedTitle(`Bóveda descifrada de ${grant.ownerEmail}`);
      setClaimedItems(
        opened.items.map((item) => ({
          id: item.id,
          data: JSON.parse(item.plaintextJson) as DecryptedVaultSecretPayload
        }))
      );
      await refreshGrants();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'No es posible reclamar el acceso todavía');
    } finally {
      setBusy(false);
    }
  };

  const waitingOwnerRequests = asOwner.filter((g) => g.status === 'WAITING');

  return (
    <Card>
      <CardHeader>
        <div className="flex flex-col justify-between gap-2 sm:flex-row sm:items-center">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <UserCheck className="h-4 w-4 text-accent" />
              4. Acceso de Emergencia por Contacto de Confianza (X25519 · Opcional)
            </CardTitle>
            <CardDescription>
              Dead Man&apos;s Switch asimétrico: cifra tu Vault DEK con la llave pública del
              contacto y bloquea la liberación tras una ventana de espera con veto inmediato.
            </CardDescription>
          </div>
          {!hasX25519Keys ? (
            <Button size="sm" variant="outline" disabled={busy} onClick={() => void handleInitX25519()}>
              <KeyRound className="h-3.5 w-3.5" />
              Inicializar Par X25519
            </Button>
          ) : null}
        </div>
      </CardHeader>

      <CardContent className="space-y-5 text-xs">
        {pubkeyFingerprintSas ? (
          <div className="rounded-lg border border-border bg-surface-elevated p-3">
            <span className="font-semibold text-muted-foreground">
              Tu Fingerprint SAS X25519 (compártelo por llamada/en persona si te agregan como contacto):
            </span>
            <p className="mt-1 font-mono text-xs font-bold tracking-wider text-accent">
              {pubkeyFingerprintSas}
            </p>
          </div>
        ) : null}

        {waitingOwnerRequests.length > 0 ? (
          <Alert variant="destructive" className="space-y-2">
            <div className="flex items-center gap-2 font-bold">
              <ShieldAlert className="h-4 w-4 shrink-0" />
              <span>¡SOLICITUD ACTIVA DE ACCESO DE EMERGENCIA!</span>
            </div>
            {waitingOwnerRequests.map((req) => (
              <div
                key={req.id}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-destructive/40 bg-surface p-2.5 text-foreground"
              >
                <span>
                  <strong>{req.contactEmailSnapshot}</strong> solicitó acceso. Se liberará el{' '}
                  <strong>{req.unlockAt ? new Date(req.unlockAt).toLocaleString() : 'N/A'}</strong>.
                </span>
                <Button
                  size="sm"
                  variant="destructive"
                  disabled={busy}
                  onClick={() => void handleRejectGrant(req.id)}
                >
                  <XCircle className="h-3.5 w-3.5" />
                  Rechazar acceso ahora
                </Button>
              </div>
            ))}
          </Alert>
        ) : null}

        {feedback ? <Alert variant="success">{feedback}</Alert> : null}
        {error ? <Alert variant="destructive">{error}</Alert> : null}

        {/* Designar contacto */}
        <div className="space-y-3 rounded-lg border border-border bg-surface-elevated p-4">
          <h4 className="font-semibold">Designar Nuevo Contacto de Confianza</h4>
          <form onSubmit={(e) => void handleLookup(e)} className="flex flex-col gap-2 sm:flex-row">
            <Input
              type="email"
              required
              placeholder="correo.familiar@ejemplo.com"
              value={contactEmail}
              onChange={(e) => setContactEmail(e.target.value)}
            />
            <Button type="submit" variant="outline" disabled={busy || !hasX25519Keys}>
              <UserPlus className="h-4 w-4" />
              Buscar Contacto
            </Button>
          </form>

          {lookupResult ? (
            <div className="space-y-3 rounded-lg border border-accent/40 bg-surface p-3">
              <div>
                <p className="font-semibold">Contacto encontrado: {lookupResult.email}</p>
                <p className="mt-1 font-mono text-[11px] text-accent">
                  Fingerprint SAS: {lookupResult.pubkeyFingerprintSha256}
                </p>
              </div>

              <label className="flex items-start gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={sasVerified}
                  onChange={(e) => setSasVerified(e.target.checked)}
                />
                <span>
                  Confirmo haber verificado fuera de banda (en persona o por llamada) que este
                  Fingerprint SAS pertenece realmente a mi contacto (protección anti-MitM).
                </span>
              </label>

              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium">Periodo de espera:</span>
                {([
                  { hrs: 48, label: '48 horas' },
                  { hrs: 168, label: '7 días' },
                  { hrs: 336, label: '14 días' }
                ] as const).map((opt) => (
                  <Button
                    key={opt.hrs}
                    size="sm"
                    variant={waitPeriodHours === opt.hrs ? 'primary' : 'outline'}
                    onClick={() => setWaitPeriodHours(opt.hrs)}
                  >
                    {opt.label}
                  </Button>
                ))}
              </div>

              <Button disabled={!sasVerified || busy} onClick={() => void handleCreateGrant()}>
                Cifrar Vault DEK para Contacto y Autorizar
              </Button>
            </div>
          ) : null}
        </div>

        <div className="grid gap-4 lg:grid-cols-2">
          {/* Grants como propietario */}
          <div className="space-y-2">
            <h4 className="font-semibold">Contactos que pueden heredar mi bóveda ({asOwner.length})</h4>
            {asOwner.length === 0 ? (
              <p className="text-muted-foreground">No has designado contactos de confianza.</p>
            ) : (
              asOwner.map((g) => (
                <div
                  key={g.id}
                  className="flex items-center justify-between gap-2 rounded-lg border border-border bg-surface-elevated p-3"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="truncate font-semibold">{g.contactEmailSnapshot}</span>
                      <Badge variant={g.status === 'WAITING' ? 'destructive' : 'outline'}>
                        {g.status}
                      </Badge>
                    </div>
                    <p className="font-mono text-[11px] text-muted-foreground">
                      Espera: {g.waitPeriodHours}h · SAS {g.pubkeyFingerprintSha256.slice(0, 14)}...
                    </p>
                  </div>
                  {g.status === 'ACTIVE' || g.status === 'WAITING' ? (
                    <Button
                      size="sm"
                      variant={g.status === 'WAITING' ? 'destructive' : 'outline'}
                      disabled={busy}
                      onClick={() => void handleRejectGrant(g.id)}
                    >
                      {g.status === 'WAITING' ? 'Rechazar' : 'Revocar'}
                    </Button>
                  ) : null}
                </div>
              ))
            )}
          </div>

          {/* Grants como contacto */}
          <div className="space-y-2">
            <h4 className="font-semibold">Bóvedas donde soy Contacto de Confianza ({asContact.length})</h4>
            {asContact.length === 0 ? (
              <p className="text-muted-foreground">Nadie te ha designado como contacto aún.</p>
            ) : (
              asContact.map((g) => (
                <div
                  key={g.id}
                  className="flex flex-col gap-2 rounded-lg border border-border bg-surface-elevated p-3"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold">{g.ownerEmail}</span>
                    <Badge variant={g.status === 'APPROVED_TIMEOUT' ? 'success' : 'outline'}>
                      {g.status}
                    </Badge>
                  </div>
                  <p className="text-[11px] text-muted-foreground">
                    Ventana: {g.waitPeriodHours}h
                    {g.unlockAt ? ` · Libera: ${new Date(g.unlockAt).toLocaleString()}` : ''}
                  </p>
                  <div className="flex flex-wrap gap-2">
                    {g.status === 'ACTIVE' ? (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={busy}
                        onClick={() => void handleRequestAccess(g.id)}
                      >
                        <Clock className="h-3.5 w-3.5" />
                        Solicitar Acceso de Emergencia
                      </Button>
                    ) : null}
                    {g.status === 'WAITING' || g.status === 'APPROVED_TIMEOUT' ? (
                      <Button
                        size="sm"
                        disabled={busy}
                        onClick={() => void handleClaimGrant(g)}
                      >
                        <Eye className="h-3.5 w-3.5" />
                        Reclamar y Descifrar Bóveda
                      </Button>
                    ) : null}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {claimedTitle ? (
          <div className="space-y-2 rounded-lg border border-success/40 bg-surface-elevated p-4">
            <h4 className="font-bold text-success">{claimedTitle}</h4>
            {claimedItems.map((entry) => (
              <div key={entry.id} className="rounded border border-border bg-surface p-2.5 font-mono text-xs">
                <strong>{entry.data.title}</strong> ({entry.data.itemType}) —{' '}
                {entry.data.itemType === 'credential'
                  ? `${entry.data.username} / ${entry.data.password}`
                  : entry.data.itemType === 'secure_note'
                    ? entry.data.body.slice(0, 120)
                    : 'Secreta descifrada en RAM'}
              </div>
            ))}
          </div>
        ) : null}
      </CardContent>
    </Card>
  );
}
