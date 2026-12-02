import * as React from 'react';
import type { AuditLogDto } from '@prisma-vault/shared';
import { AlertTriangle, KeyRound, ShieldCheck } from 'lucide-react';
import { useTheme } from '../../app/ThemeProvider';
import { useVaultSession } from '../../app/VaultSessionProvider';
import { Alert } from '../../components/ui/alert';
import { Badge } from '../../components/ui/badge';
import { Button } from '../../components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../../components/ui/card';
import { Input } from '../../components/ui/input';
import { Switch } from '../../components/ui/switch';
import { apiClient, getApiMode } from '../../lib/api-client';

export function SettingsPage() {
  const { theme, setTheme } = useTheme();
  const { accessToken, idleMinutes, setIdleMinutes } = useVaultSession();
  const [keys, setKeys] = React.useState(() =>
    getApiMode() === 'demo' ? apiClient.getDemoWebauthnKeys() : []
  );
  const [newKeyLabel, setNewKeyLabel] = React.useState('');
  const [logs, setLogs] = React.useState<AuditLogDto[]>([]);

  React.useEffect(() => {
    if (!accessToken) return;
    void apiClient.listAuditLogs(accessToken).then(setLogs);
  }, [accessToken]);

  const handleAddKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newKeyLabel.trim()) return;
    if (getApiMode() === 'demo') {
      await apiClient.registerDemoWebauthnKey(newKeyLabel.trim());
      setKeys([...apiClient.getDemoWebauthnKeys()]);
      setNewKeyLabel('');
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Configuración y Auditoría</h1>
        <p className="text-sm text-muted-foreground">
          Gestión de llaves FIDO2/WebAuthn multi-dispositivo, bloqueo por inactividad y registro
          inmutable.
        </p>
      </div>

      <div className="grid gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">Llaves FIDO2 / WebAuthn (Sin SMS)</CardTitle>
            <CardDescription>
              Registra al menos 2 llaves independientes para sobrevivir al robo de tu dispositivo
              principal.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            {keys.length < 2 ? (
              <Alert variant="warning" className="flex items-start gap-2 text-xs">
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-warning" />
                <span>
                  Solo tienes <strong>{keys.length}</strong> llave activa. Registra una segunda llave
                  de respaldo para evitar bloqueos ante robo.
                </span>
              </Alert>
            ) : (
              <Alert variant="success" className="flex items-center gap-2 text-xs">
                <ShieldCheck className="h-4 w-4 shrink-0 text-success" />
                <span>Redundancia FIDO2 correcta: {keys.length} llaves activas.</span>
              </Alert>
            )}

            <div className="space-y-2">
              {keys.map((k) => (
                <div
                  key={k.id}
                  className="flex items-center justify-between rounded-lg border border-border bg-surface-elevated p-3 text-xs"
                >
                  <div className="flex items-center gap-2">
                    <KeyRound className="h-4 w-4 text-accent" />
                    <span className="font-medium">{k.deviceLabel}</span>
                  </div>
                  <Badge variant="success">Activa</Badge>
                </div>
              ))}
            </div>

            <form onSubmit={(e) => void handleAddKey(e)} className="flex gap-2">
              <Input
                placeholder="Etiqueta nueva llave (ej. YubiKey Oficina)"
                value={newKeyLabel}
                onChange={(e) => setNewKeyLabel(e.target.value)}
              />
              <Button type="submit" size="sm" variant="outline">
                Agregar
              </Button>
            </form>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">Auto-Lock RAM y Apariencia Bitema</CardTitle>
            <CardDescription>
              Al expirar el temporizador se ejecuta <code>Uint8Array.fill(0)</code> en el Web
              Worker.
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="flex items-center justify-between rounded-lg border border-border bg-surface-elevated p-3">
              <div>
                <p className="text-sm font-medium">Modo Oscuro</p>
                <p className="text-xs text-muted-foreground">Tema bitema sin FOUC</p>
              </div>
              <Switch
                label="Alternar modo oscuro"
                checked={theme === 'dark'}
                onCheckedChange={(checked) => setTheme(checked ? 'dark' : 'light')}
              />
            </div>

            <div className="space-y-2">
              <p className="text-xs font-medium text-muted-foreground">
                Tiempo de Bloqueo Automático por Inactividad
              </p>
              <div className="flex gap-2">
                <Button
                  size="sm"
                  variant={idleMinutes === 5 ? 'primary' : 'outline'}
                  onClick={() => setIdleMinutes(5)}
                >
                  5 minutos (Recomendado)
                </Button>
                <Button
                  size="sm"
                  variant={idleMinutes === 15 ? 'primary' : 'outline'}
                  onClick={() => setIdleMinutes(15)}
                >
                  15 minutos
                </Button>
              </div>
            </div>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Registro Inmutable de Auditoría (`audit_logs`)</CardTitle>
          <CardDescription>
            Solo lectura (protegido por trigger PostgreSQL append-only contra UPDATE/DELETE).
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-2">
          {logs.map((log) => (
            <div
              key={log.id}
              className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-surface-elevated px-3 py-2 text-xs"
            >
              <div className="flex items-center gap-2">
                <Badge
                  variant={
                    log.severity === 'CRITICAL'
                      ? 'destructive'
                      : log.severity === 'WARN'
                        ? 'warning'
                        : 'outline'
                  }
                >
                  {log.severity}
                </Badge>
                <span className="font-mono font-semibold">{log.eventType}</span>
                <span className="text-muted-foreground">({log.outcome})</span>
              </div>
              <div className="font-mono text-[11px] text-muted-foreground">
                {log.ipAddress ?? 'N/A'} · {new Date(log.createdAt).toLocaleString()}
              </div>
            </div>
          ))}
        </CardContent>
      </Card>
    </div>
  );
}
