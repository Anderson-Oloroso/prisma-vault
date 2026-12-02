import * as React from 'react';
import { AlertTriangle, CheckCircle2, ShieldCheck } from 'lucide-react';
import { Alert } from '../../components/ui/alert';
import { Button } from '../../components/ui/button';
import { Input } from '../../components/ui/input';
import { cryptoClient } from '../../lib/crypto-client';

export function RecoveryKeyVerifyStep({
  recoveryMnemonic,
  onVerified
}: {
  recoveryMnemonic: string;
  onVerified: () => void;
}) {
  const words = React.useMemo(
    () => recoveryMnemonic.trim().toLowerCase().split(/\s+/),
    [recoveryMnemonic]
  );

  const [indices, setIndices] = React.useState<number[]>([]);
  const [answers, setAnswers] = React.useState<Record<number, string>>({});
  const [error, setError] = React.useState<string | null>(null);

  React.useEffect(() => {
    let cancelled = false;
    void cryptoClient.pickRecoveryVerifyIndices().then(({ indices: picked }) => {
      if (!cancelled) {
        setIndices(picked);
        setAnswers({});
        setError(null);
      }
    });
    return () => {
      cancelled = true;
    };
  }, [recoveryMnemonic]);

  const matchedCount = React.useMemo(() => {
    let matches = 0;
    for (const idx of indices) {
      const expected = words[idx] ?? '';
      const typed = (answers[idx] ?? '').trim().toLowerCase();
      if (expected && typed === expected) {
        matches += 1;
      }
    }
    return matches;
  }, [indices, words, answers]);

  const allValid = indices.length === 3 && matchedCount === 3;

  const handleConfirm = (e: React.FormEvent) => {
    e.preventDefault();
    if (!allValid) {
      setError('Verifica que las 3 palabras solicitadas coincidan exactamente con tu Recovery Key.');
      return;
    }
    setAnswers({});
    setError(null);
    onVerified();
  };

  return (
    <form
      onSubmit={handleConfirm}
      className="no-print mt-4 space-y-3 rounded-lg border border-accent/40 bg-surface-elevated p-4"
    >
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <ShieldCheck className="h-4 w-4 text-accent" />
          <h4 className="text-xs font-bold uppercase tracking-wide">
            Compuerta Obligatoria de Respaldo ({matchedCount}/3 verificadas)
          </h4>
        </div>
        {allValid ? (
          <span className="inline-flex items-center gap-1 text-xs font-medium text-success">
            <CheckCircle2 className="h-3.5 w-3.5" /> Respaldo Confirmado
          </span>
        ) : null}
      </div>

      <p className="text-xs text-muted-foreground">
        Antes de continuar, confirma que guardaste tu <strong>Recovery Key de 24 palabras</strong>{' '}
        ingresando las palabras en estas posiciones exactas:
      </p>

      <div className="grid gap-2.5 sm:grid-cols-3">
        {indices.map((idx) => {
          const wordNumber = idx + 1;
          const expected = words[idx] ?? '';
          const typed = (answers[idx] ?? '').trim().toLowerCase();
          const ok = Boolean(expected && typed === expected);
          return (
            <div key={idx} className="space-y-1">
              <label htmlFor={`rk-verify-word-${wordNumber}`} className="text-xs font-medium">
                Palabra #{wordNumber}
              </label>
              <Input
                id={`rk-verify-word-${wordNumber}`}
                type="text"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                placeholder={`Palabra ${wordNumber}`}
                className={`font-mono text-xs lowercase ${ok ? 'border-success' : ''}`}
                value={answers[idx] ?? ''}
                onChange={(e) => {
                  setError(null);
                  setAnswers((prev) => ({ ...prev, [idx]: e.target.value }));
                }}
              />
            </div>
          );
        })}
      </div>

      {error ? (
        <Alert variant="destructive" role="alert" className="flex items-center gap-2 text-xs">
          <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
          <span>{error}</span>
        </Alert>
      ) : null}

      <Button type="submit" className="w-full" disabled={!allValid}>
        Confirmar 3 palabras y activar bóveda
      </Button>
    </form>
  );
}
