import * as React from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { AppShell, type AppRoute } from './app/AppShell';
import { ThemeProvider } from './app/ThemeProvider';
import { useVaultSession, VaultSessionProvider } from './app/VaultSessionProvider';
import { RecoverMasterPasswordPage } from './features/auth/RecoverMasterPasswordPage';
import { RegisterPage } from './features/auth/RegisterPage';
import { UnlockPage } from './features/auth/UnlockPage';
import { DocumentsPage } from './features/documents/DocumentsPage';
import { EmergencyPage } from './features/emergency/EmergencyPage';
import { SettingsPage } from './features/settings/SettingsPage';
import { VaultPage } from './features/vault/VaultPage';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: false,
      refetchOnWindowFocus: false
    }
  }
});

function VaultRouter() {
  const { status } = useVaultSession();
  const [authScreen, setAuthScreen] = React.useState<'unlock' | 'register' | 'recover'>('unlock');
  const [route, setRoute] = React.useState<AppRoute>('vault');

  if (status !== 'unlocked') {
    if (authScreen === 'register') {
      return <RegisterPage onBackToUnlock={() => setAuthScreen('unlock')} />;
    }
    if (authScreen === 'recover') {
      return <RecoverMasterPasswordPage onBackToUnlock={() => setAuthScreen('unlock')} />;
    }
    return (
      <UnlockPage
        onGoRegister={() => setAuthScreen('register')}
        onGoRecover={() => setAuthScreen('recover')}
      />
    );
  }

  return (
    <AppShell activeRoute={route} onNavigate={setRoute}>
      {route === 'vault' ? <VaultPage /> : null}
      {route === 'documents' ? <DocumentsPage /> : null}
      {route === 'emergency' ? <EmergencyPage /> : null}
      {route === 'settings' ? <SettingsPage /> : null}
    </AppShell>
  );
}

export function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <ThemeProvider>
        <VaultSessionProvider>
          <VaultRouter />
        </VaultSessionProvider>
      </ThemeProvider>
    </QueryClientProvider>
  );
}
