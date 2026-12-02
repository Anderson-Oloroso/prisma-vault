import * as React from 'react';
import { Download, FileLock2, Upload } from 'lucide-react';
import { DOCUMENT_LIMITS } from '@prisma-vault/shared';
import { useVaultSession } from '../../app/VaultSessionProvider';
import { Alert } from '../../components/ui/alert';
import { Badge } from '../../components/ui/badge';
import { Button } from '../../components/ui/button';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '../../components/ui/card';
import { Progress } from '../../components/ui/progress';
import { formatBytes } from '../../lib/utils';

export function DocumentsPage() {
  const { documents, uploadEncryptedFile, downloadDecryptedFile } = useVaultSession();
  const [progress, setProgress] = React.useState<number | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [downloadingId, setDownloadingId] = React.useState<string | null>(null);
  const fileInputRef = React.useRef<HTMLInputElement | null>(null);

  const handleFile = async (file: File) => {
    setError(null);
    if (file.size > DOCUMENT_LIMITS.MAX_PLAINTEXT_BYTES) {
      setError('El documento excede el límite máximo permitido de 50 MiB.');
      return;
    }
    setProgress(5);
    try {
      await uploadEncryptedFile(file, (pct) => setProgress(pct));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error cifrando documento');
    } finally {
      window.setTimeout(() => setProgress(null), 800);
    }
  };

  const handleDownload = async (docId: string) => {
    const doc = documents.find((d) => d.id === docId);
    if (!doc) return;
    setDownloadingId(docId);
    setError(null);
    try {
      const { filename, mimeType, bytes } = await downloadDecryptedFile(doc);
      const blob = new Blob([bytes], { type: mimeType });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = filename;
      link.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Error descifrando documento');
    } finally {
      setDownloadingId(null);
    }
  };

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-2xl font-bold tracking-tight">Documentos Legales Cifrados</h1>
        <p className="text-sm text-muted-foreground">
          Cifrado streaming por chunks de <strong>1 MiB</strong> con <code>FileKey</code> aleatoria
          (256-bit) y <code>XChaCha20-Poly1305</code>. Máximo 50 MiB por archivo.
        </p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Subir Documento (Escrituras, Contratos, IDs)</CardTitle>
          <CardDescription>
            El nombre real y el MIME se cifran antes de subir; el bucket R2/MinIO solo ve un UUID
            opaco.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex flex-col items-center justify-center rounded-xl border-2 border-dashed border-border bg-surface-elevated p-8 text-center">
            <FileLock2 className="h-8 w-8 text-accent" />
            <p className="mt-2 text-sm font-medium">
              Selecciona un PDF, imagen o archivo legal (&lt;= 50 MiB)
            </p>
            <input
              ref={fileInputRef}
              type="file"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) void handleFile(file);
                e.target.value = '';
              }}
            />
            <Button
              className="mt-4"
              variant="outline"
              onClick={() => fileInputRef.current?.click()}
              disabled={progress !== null}
            >
              <Upload className="h-4 w-4" />
              Cifrar por Chunks y Subir
            </Button>
          </div>

          {progress !== null ? (
            <div className="space-y-1.5" aria-live="polite">
              <div className="flex justify-between text-xs text-muted-foreground">
                <span>Cifrando chunks de 1 MiB en Web Worker...</span>
                <span>{progress}%</span>
              </div>
              <Progress value={progress} label="Progreso de cifrado de documento" />
            </div>
          ) : null}

          {error ? (
            <Alert variant="destructive" role="alert" className="text-xs">
              {error}
            </Alert>
          ) : null}
        </CardContent>
      </Card>

      <div className="grid gap-3 md:grid-cols-2">
        {documents.map((doc) => (
          <Card key={doc.id}>
            <CardContent className="flex items-center justify-between gap-3 p-4">
              <div className="min-w-0 space-y-1">
                <div className="flex items-center gap-2">
                  <span className="truncate font-mono text-xs font-semibold">{doc.objectKey}</span>
                  <Badge variant="success">{doc.status}</Badge>
                </div>
                <p className="text-xs text-muted-foreground">
                  {formatBytes(doc.totalCiphertextBytes)} cifrados · {doc.chunkCount} chunk(s) de 1
                  MiB
                </p>
                <p className="truncate font-mono text-[11px] text-muted-foreground">
                  SHA-256: {doc.checksumSha256.slice(0, 24)}...
                </p>
              </div>
              <Button
                size="sm"
                variant="outline"
                disabled={downloadingId === doc.id}
                onClick={() => void handleDownload(doc.id)}
              >
                <Download className="h-4 w-4" />
                {downloadingId === doc.id ? 'Descifrando...' : 'Descifrar'}
              </Button>
            </CardContent>
          </Card>
        ))}
      </div>
    </div>
  );
}
