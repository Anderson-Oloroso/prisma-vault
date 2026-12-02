import * as React from 'react';
import {
  Check,
  Copy,
  Eye,
  EyeOff,
  FileKey2,
  KeyRound,
  Plus,
  Search,
  Shield,
  StickyNote,
  Trash2,
  Wand2
} from 'lucide-react';
import type { DecryptedVaultSecretPayload, VaultItemType } from '@prisma-vault/shared';
import { useVaultSession, type DecryptedVaultEntry } from '../../app/VaultSessionProvider';
import { Alert } from '../../components/ui/alert';
import { Badge } from '../../components/ui/badge';
import { Button } from '../../components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../../components/ui/card';
import { Dialog } from '../../components/ui/dialog';
import { Input } from '../../components/ui/input';
import { TabsList } from '../../components/ui/tabs';
import { Textarea } from '../../components/ui/textarea';
import { generateStrongPassword } from '../../lib/emergency-kit-pdf';
import { copySecretWithAutoClear } from '../../lib/zeroize';
import { LiveTotpWidget } from './LiveTotpWidget';

type FilterTab = 'all' | VaultItemType;

function SecretRow({ label, value }: { label: string; value: string }) {
  const [revealed, setRevealed] = React.useState(false);
  const [copied, setCopied] = React.useState(false);

  const handleCopy = async () => {
    await copySecretWithAutoClear(value);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="rounded-lg border border-border bg-surface-elevated p-3">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-muted-foreground">{label}</span>
        <div className="flex items-center gap-1">
          <Button
            size="sm"
            variant="ghost"
            onClick={() => setRevealed((v) => !v)}
            aria-label={revealed ? `Ocultar ${label}` : `Revelar ${label}`}
          >
            {revealed ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
          </Button>
          <Button
            size="sm"
            variant="ghost"
            onClick={() => void handleCopy()}
            aria-label={`Copiar ${label}`}
          >
            {copied ? <Check className="h-3.5 w-3.5 text-success" /> : <Copy className="h-3.5 w-3.5" />}
          </Button>
        </div>
      </div>
      <p className="mt-1 font-mono text-sm break-all">
        {revealed ? value : '••••••••••••••••••••'}
      </p>
    </div>
  );
}

export function VaultPage() {
  const { items, createVaultSecret, deleteVaultSecret } = useVaultSession();
  const [query, setQuery] = React.useState('');
  const [filter, setFilter] = React.useState<FilterTab>('all');
  const [selectedId, setSelectedId] = React.useState<string | null>(null);
  const [createOpen, setCreateOpen] = React.useState(false);

  // Create form state
  const [newType, setNewType] = React.useState<'credential' | 'totp' | 'ssh_key' | 'secure_note'>(
    'credential'
  );
  const [title, setTitle] = React.useState('');
  const [username, setUsername] = React.useState('');
  const [password, setPassword] = React.useState('');
  const [url, setUrl] = React.useState('');
  const [totpSecret, setTotpSecret] = React.useState('');
  const [notes, setNotes] = React.useState('');
  const [saving, setSaving] = React.useState(false);

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return items.filter((entry) => {
      if (filter !== 'all' && entry.data.itemType !== filter) return false;
      if (!q) return true;
      return JSON.stringify(entry.data).toLowerCase().includes(q);
    });
  }, [items, filter, query]);

  const selected: DecryptedVaultEntry | null = React.useMemo(() => {
    if (selectedId) {
      return items.find((i) => i.meta.id === selectedId) ?? filtered[0] ?? null;
    }
    return filtered[0] ?? null;
  }, [items, filtered, selectedId]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim()) return;
    setSaving(true);
    try {
      let payload: DecryptedVaultSecretPayload;
      if (newType === 'credential') {
        payload = {
          itemType: 'credential',
          title: title.trim(),
          username: username.trim(),
          password,
          ...(url.trim() ? { url: url.trim() } : {}),
          ...(totpSecret.trim() ? { totpSecret: totpSecret.trim() } : {}),
          ...(notes.trim() ? { notes: notes.trim() } : {})
        };
      } else if (newType === 'totp') {
        payload = {
          itemType: 'totp',
          title: title.trim(),
          issuer: url.trim() || title.trim(),
          accountName: username.trim() || 'principal',
          secret: totpSecret.trim() || 'JBSWY3DPEHPK3PXP',
          periodSeconds: 30,
          digits: 6
        };
      } else if (newType === 'ssh_key') {
        payload = {
          itemType: 'ssh_key',
          title: title.trim(),
          fingerprint: 'SHA256:client-encrypted-key',
          publicKey: username.trim() || 'ssh-ed25519 AAAA...',
          privateKey: notes.trim() || password,
          ...(notes.trim() ? { notes: notes.trim() } : {})
        };
      } else {
        payload = {
          itemType: 'secure_note',
          title: title.trim(),
          body: notes.trim()
        };
      }
      await createVaultSecret(payload);
      setCreateOpen(false);
      setTitle('');
      setUsername('');
      setPassword('');
      setUrl('');
      setTotpSecret('');
      setNotes('');
    } finally {
      setSaving(false);
    }
  };

  const renderIcon = (t: VaultItemType) => {
    if (t === 'totp') return <Shield className="h-4 w-4 text-success" />;
    if (t === 'ssh_key') return <FileKey2 className="h-4 w-4 text-warning" />;
    if (t === 'secure_note') return <StickyNote className="h-4 w-4 text-accent" />;
    return <KeyRound className="h-4 w-4 text-accent" />;
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">Bóveda Cifrada</h1>
          <p className="text-sm text-muted-foreground">
            Descifrado en RAM del navegador mediante XChaCha20-Poly1305. Búsqueda 100 % local.
          </p>
        </div>
        <Button onClick={() => setCreateOpen(true)}>
          <Plus className="h-4 w-4" />
          Nuevo Secreto
        </Button>
      </div>

      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
        <div className="relative flex-1 max-w-md">
          <Search className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-muted-foreground" />
          <Input
            aria-label="Buscar en bóveda en memoria"
            className="pl-9"
            placeholder="Buscar cuentas, bancos, TOTP o llaves..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
        </div>
        <TabsList<FilterTab>
          value={filter}
          onChange={setFilter}
          tabs={[
            { value: 'all', label: `Todos (${items.length})` },
            { value: 'credential', label: 'Credenciales' },
            { value: 'totp', label: '2FA / TOTP' },
            { value: 'ssh_key', label: 'Llaves SSH' },
            { value: 'secure_note', label: 'Notas' }
          ]}
        />
      </div>

      <div className="grid gap-5 lg:grid-cols-12">
        {/* Left List */}
        <div className="space-y-2.5 lg:col-span-5">
          {filtered.length === 0 ? (
            <Card>
              <CardContent className="py-8 text-center text-sm text-muted-foreground">
                No hay secretos que coincidan con tu búsqueda en memoria.
              </CardContent>
            </Card>
          ) : (
            filtered.map((entry) => {
              const isSelected = selected?.meta.id === entry.meta.id;
              return (
                <button
                  key={entry.meta.id}
                  type="button"
                  onClick={() => setSelectedId(entry.meta.id)}
                  className={`flex w-full items-center justify-between gap-3 rounded-xl border p-4 text-left transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent ${
                    isSelected
                      ? 'border-accent bg-accent/10'
                      : 'border-border bg-surface hover:bg-surface-elevated'
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-3">
                    <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-surface-elevated">
                      {renderIcon(entry.data.itemType)}
                    </div>
                    <div className="min-w-0">
                      <p className="truncate text-sm font-semibold">{entry.data.title}</p>
                      <p className="truncate text-xs text-muted-foreground">
                        {entry.data.itemType === 'credential'
                          ? entry.data.username
                          : entry.data.itemType === 'totp'
                            ? `${entry.data.issuer} · ${entry.data.accountName}`
                            : entry.data.itemType === 'ssh_key'
                              ? entry.data.fingerprint
                              : 'Nota cifrada Zero-Knowledge'}
                      </p>
                    </div>
                  </div>
                  <Badge variant="outline">v{entry.meta.itemVersion}</Badge>
                </button>
              );
            })
          )}
        </div>

        {/* Right Detail Viewer */}
        <div className="lg:col-span-7">
          {selected ? (
            <Card>
              <CardHeader className="flex flex-row items-start justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2">
                    <CardTitle>{selected.data.title}</CardTitle>
                    <Badge>{selected.data.itemType}</Badge>
                  </div>
                  <CardDescription className="mt-1 font-mono text-xs">
                    ID: {selected.meta.id} · Versión {selected.meta.itemVersion} · AAD Verificado
                  </CardDescription>
                </div>
                <Button
                  variant="ghost"
                  size="sm"
                  aria-label="Eliminar ítem"
                  onClick={() => void deleteVaultSecret(selected.meta.id)}
                >
                  <Trash2 className="h-4 w-4 text-destructive" />
                </Button>
              </CardHeader>

              <CardContent className="space-y-4">
                {selected.data.itemType === 'credential' ? (
                  <>
                    <div className="rounded-lg border border-border bg-surface-elevated p-3">
                      <span className="text-xs font-medium text-muted-foreground">Usuario</span>
                      <p className="mt-1 font-mono text-sm break-all">{selected.data.username}</p>
                    </div>
                    <SecretRow label="Contraseña" value={selected.data.password} />
                    {selected.data.url ? (
                      <div className="rounded-lg border border-border bg-surface-elevated p-3">
                        <span className="text-xs font-medium text-muted-foreground">URL</span>
                        <p className="mt-1 font-mono text-xs break-all text-accent">
                          {selected.data.url}
                        </p>
                      </div>
                    ) : null}
                    {selected.data.totpSecret ? (
                      <LiveTotpWidget
                        secret={selected.data.totpSecret}
                        issuer={selected.data.title}
                      />
                    ) : null}
                    {selected.data.recoveryCodes && selected.data.recoveryCodes.length > 0 ? (
                      <div className="rounded-lg border border-border bg-surface-elevated p-3">
                        <p className="mb-2 text-xs font-semibold uppercase text-muted-foreground">
                          Códigos de Recuperación 2FA Resguardados
                        </p>
                        <div className="grid grid-cols-2 gap-2 font-mono text-xs">
                          {selected.data.recoveryCodes.map((rc) => (
                            <span key={rc} className="rounded border border-border bg-surface px-2 py-1">
                              {rc}
                            </span>
                          ))}
                        </div>
                      </div>
                    ) : null}
                    {selected.data.notes ? (
                      <Alert variant="info" className="text-xs">
                        {selected.data.notes}
                      </Alert>
                    ) : null}
                  </>
                ) : null}

                {selected.data.itemType === 'totp' ? (
                  <>
                    <LiveTotpWidget
                      secret={selected.data.secret}
                      issuer={selected.data.issuer}
                      periodSeconds={selected.data.periodSeconds}
                      digits={selected.data.digits}
                    />
                    <SecretRow label="Semilla Base32" value={selected.data.secret} />
                    {selected.data.recoveryCodes && selected.data.recoveryCodes.length > 0 ? (
                      <div className="rounded-lg border border-border bg-surface-elevated p-3 font-mono text-xs">
                        {selected.data.recoveryCodes.join(' · ')}
                      </div>
                    ) : null}
                  </>
                ) : null}

                {selected.data.itemType === 'ssh_key' ? (
                  <>
                    <div className="rounded-lg border border-border bg-surface-elevated p-3">
                      <span className="text-xs font-medium text-muted-foreground">Fingerprint</span>
                      <p className="mt-1 font-mono text-xs break-all">{selected.data.fingerprint}</p>
                    </div>
                    <div className="rounded-lg border border-border bg-surface-elevated p-3">
                      <span className="text-xs font-medium text-muted-foreground">Llave Pública</span>
                      <p className="mt-1 font-mono text-xs break-all">{selected.data.publicKey}</p>
                    </div>
                    <SecretRow label="Llave Privada" value={selected.data.privateKey} />
                    {selected.data.passphrase ? (
                      <SecretRow label="Passphrase" value={selected.data.passphrase} />
                    ) : null}
                  </>
                ) : null}

                {selected.data.itemType === 'secure_note' ? (
                  <div className="whitespace-pre-wrap rounded-lg border border-border bg-surface-elevated p-4 text-sm leading-relaxed">
                    {selected.data.body}
                  </div>
                ) : null}
              </CardContent>
            </Card>
          ) : (
            <Card>
              <CardContent className="py-12 text-center text-sm text-muted-foreground">
                Selecciona un secreto para descifrarlo en pantalla o crea uno nuevo.
              </CardContent>
            </Card>
          )}
        </div>
      </div>

      {/* Create Secret Modal */}
      <Dialog
        open={createOpen}
        onClose={() => setCreateOpen(false)}
        title="Nuevo Ítem Cifrado"
        description="Se cifrará con Vault DEK + XChaCha20-Poly1305 antes de enviarse."
      >
        <form onSubmit={(e) => void handleCreate(e)} className="space-y-4">
          <TabsList
            value={newType}
            onChange={setNewType}
            tabs={[
              { value: 'credential', label: 'Credencial' },
              { value: 'totp', label: 'TOTP' },
              { value: 'ssh_key', label: 'Llave SSH' },
              { value: 'secure_note', label: 'Nota' }
            ]}
          />
          <div className="space-y-1.5">
            <label htmlFor="item-title" className="text-xs font-medium">
              Título
            </label>
            <Input
              id="item-title"
              required
              placeholder="Ej. AWS Root / Banco / ProtonMail"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
            />
          </div>

          {newType !== 'secure_note' ? (
            <div className="space-y-1.5">
              <label htmlFor="item-user" className="text-xs font-medium">
                {newType === 'ssh_key' ? 'Llave Pública' : 'Usuario / Correo'}
              </label>
              <Input
                id="item-user"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
              />
            </div>
          ) : null}

          {newType === 'credential' ? (
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <label htmlFor="item-pass" className="text-xs font-medium">
                  Contraseña
                </label>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={() => setPassword(generateStrongPassword(22))}
                >
                  <Wand2 className="h-3.5 w-3.5" />
                  Generar CSPRNG
                </Button>
              </div>
              <Input
                id="item-pass"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
          ) : null}

          {newType === 'credential' || newType === 'totp' ? (
            <div className="space-y-1.5">
              <label htmlFor="item-totp" className="text-xs font-medium">
                Semilla TOTP Base32 {newType === 'credential' ? '(Opcional)' : '(Requerida)'}
              </label>
              <Input
                id="item-totp"
                className="font-mono uppercase"
                placeholder="JBSWY3DPEHPK3PXP"
                value={totpSecret}
                onChange={(e) => setTotpSecret(e.target.value)}
              />
            </div>
          ) : null}

          <div className="space-y-1.5">
            <label htmlFor="item-notes" className="text-xs font-medium">
              {newType === 'ssh_key' ? 'Llave Privada / Notas' : 'Notas Seguras'}
            </label>
            <Textarea
              id="item-notes"
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
            />
          </div>

          <div className="flex justify-end gap-2">
            <Button variant="outline" onClick={() => setCreateOpen(false)}>
              Cancelar
            </Button>
            <Button type="submit" disabled={saving}>
              {saving ? 'Cifrando en Worker...' : 'Cifrar y Guardar'}
            </Button>
          </div>
        </form>
      </Dialog>
    </div>
  );
}
