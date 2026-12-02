import {
  FileText,
  KeyRound,
  Lock,
  Moon,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Sun
} from 'lucide-react';
import { Badge } from '../components/ui/badge';
import { Button } from '../components/ui/button';
import { getApiMode } from '../lib/api-client';
import { cn } from '../lib/utils';
import { useTheme } from './ThemeProvider';
import { useVaultSession } from './VaultSessionProvider';

export type AppRoute = 'vault' | 'documents' | 'emergency' | 'settings';

export function AppShell({
  activeRoute,
  onNavigate,
  children
}: {
  activeRoute: AppRoute;
  onNavigate: (route: AppRoute) => void;
  children: React.ReactNode;
}) {
  const { theme, toggleTheme } = useTheme();
  const { status, user, secondsRemaining, lockVault, triggerPanicLock, touchActivity } =
    useVaultSession();

  const minutes = Math.floor(secondsRemaining / 60);
  const seconds = secondsRemaining % 60;
  const countdown = `${String(minutes).padStart(2, '0')}:${String(seconds).padStart(2, '0')}`;

  const navItems: Array<{ id: AppRoute; label: string; icon: React.ComponentType<{ className?: string }> }> = [
    { id: 'vault', label: 'Bóveda', icon: KeyRound },
    { id: 'documents', label: 'Documentos', icon: FileText },
    { id: 'emergency', label: 'Emergencia', icon: ShieldAlert },
    { id: 'settings', label: 'Seguridad', icon: Settings }
  ];

  return (
    <div
      className="flex min-h-screen flex-col bg-background text-foreground"
      onMouseDown={touchActivity}
      onKeyDown={touchActivity}
    >
      {/* Top Security Bar */}
      <header className="no-print sticky top-0 z-30 border-b border-border bg-surface/95 backdrop-blur-xs">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-3 px-4 py-3">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-accent text-accent-foreground">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-bold tracking-tight sm:text-base">Prisma Vault</span>
                <Badge variant={getApiMode() === 'live' ? 'success' : 'default'}>
                  {getApiMode() === 'live' ? 'Live API' : 'Zero-Knowledge Demo'}
                </Badge>
              </div>
              <p className="hidden text-xs text-muted-foreground sm:block">
                {user?.email ?? 'Sesión Zero-Knowledge'} · Worker AEAD en RAM volátil
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            {status === 'unlocked' ? (
              <Badge variant="outline" className="hidden font-mono sm:inline-flex">
                Auto-Lock {countdown}
              </Badge>
            ) : null}

            <Button
              variant="ghost"
              size="sm"
              onClick={toggleTheme}
              aria-label={theme === 'dark' ? 'Cambiar a modo claro' : 'Cambiar a modo oscuro'}
            >
              {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
            </Button>

            <Button
              variant="outline"
              size="sm"
              onClick={() => void lockVault()}
              title="Bloquear y limpiar RAM"
            >
              <Lock className="h-4 w-4" />
              <span className="hidden sm:inline">Bloquear</span>
            </Button>

            <Button
              variant="destructive"
              size="sm"
              onClick={() => void triggerPanicLock()}
              title="Panic Lock: revoca sesiones y destruye llaves en RAM"
            >
              <ShieldAlert className="h-4 w-4" />
              <span className="hidden md:inline">Panic Lock</span>
            </Button>
          </div>
        </div>
      </header>

      {/* Main Content + Desktop Sidebar */}
      <div className="no-print mx-auto flex w-full max-w-7xl flex-1 gap-6 px-4 py-6 pb-24 md:pb-8">
        <aside className="hidden w-56 shrink-0 md:block">
          <nav aria-label="Navegación principal" className="sticky top-20 flex flex-col gap-1">
            {navItems.map((item) => {
              const Icon = item.icon;
              const active = activeRoute === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onNavigate(item.id)}
                  className={cn(
                    'flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors cursor-pointer text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-accent',
                    active
                      ? 'bg-accent text-accent-foreground shadow-xs'
                      : 'text-muted-foreground hover:bg-surface hover:text-foreground'
                  )}
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </aside>

        <main className="min-w-0 flex-1">{children}</main>
      </div>

      {/* Mobile Bottom Navigation */}
      <nav
        aria-label="Navegación móvil"
        className="no-print fixed inset-x-0 bottom-0 z-30 flex border-t border-border bg-surface md:hidden"
      >
        {navItems.map((item) => {
          const Icon = item.icon;
          const active = activeRoute === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onNavigate(item.id)}
              className={cn(
                'flex flex-1 flex-col items-center justify-center gap-1 py-2.5 text-xs font-medium cursor-pointer',
                active ? 'text-accent' : 'text-muted-foreground'
              )}
            >
              <Icon className="h-4 w-4" />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>
    </div>
  );
}
