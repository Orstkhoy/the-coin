import React, { useCallback, useEffect, useRef, useState } from 'react';
import { AppState, Platform, StatusBar } from 'react-native';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';
import * as ScreenCapture from 'expo-screen-capture';
import { LockKeyhole } from 'lucide-react-native';
import { Network, Profile, Secret } from './src/engine';
import { Onboarding } from './src/Onboarding';
import { Wallet } from './src/Wallet';
import {
  clearVault,
  Config,
  defaults,
  exists,
  MAINNET,
  read,
  readRpcAuth,
  store,
  unlock,
  write,
  writeRpcAuth,
} from './src/vault';
import {
  Busy,
  Button,
  Card,
  Choices,
  Header,
  Notice,
  Page,
  Txt,
  useColors,
} from './src/ui';

const isBackground = () => AppState.currentState === 'background';

type Session =
  | { mode: 'loading' | 'locked' | 'new' }
  | { mode: 'open'; profile: Profile };

function Shell() {
  const c = useColors();
  const [cfg, setCfg] = useState(defaults);
  const [sessionState, setSession] = useState<Session>({ mode: 'loading' });
  const { mode } = sessionState;
  const profile = sessionState.mode === 'open' ? sessionState.profile : undefined;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [revision, rev] = useState(0);

  const epoch = useRef(0);
  const working = useRef(false);
  const auth = useRef(false);
  const current = useRef(defaults);
  const stored = useRef(false);

  ScreenCapture.usePreventScreenCapture();

  const lock = useCallback(() => {
    epoch.current++;
    working.current = false;
    setBusy(false);
    setError('');
    setSession({ mode: stored.current ? 'locked' : 'new' });
    rev((n) => n + 1);
  }, []);

  const run = useCallback((f: () => Promise<void>) => {
    if (working.current) return;
    const id = epoch.current;
    working.current = true;
    setBusy(true);
    setError('');
    void f()
      .catch((e) => {
        if (id === epoch.current) {
          setError(e instanceof Error ? e.message : String(e));
        }
      })
      .finally(() => {
        if (id === epoch.current) {
          working.current = false;
          setBusy(false);
        }
      });
  }, []);

  const openNetwork = async (n: Network) => {
    const storedCfg = await read<Config>('config:' + n);
    let rpcAuth = await readRpcAuth(n, storedCfg?.rpc ?? '');
    if (storedCfg && storedCfg.rpcAuth) {
      if (!rpcAuth && storedCfg.rpc) {
        rpcAuth = storedCfg.rpcAuth;
        await writeRpcAuth(n, storedCfg.rpc, rpcAuth);
      }
      const { rpcAuth: _legacy, ...sanitized } = storedCfg;
      await write('config:' + n, sanitized);
    }
    const settings: Config = {
      ...defaults,
      ...(storedCfg || {}),
      network: n,
      explorer: storedCfg?.explorer ?? (n === 'mainnet' ? MAINNET : ''),
      rpcAuth,
    };
    const has = await exists(n);
    await write('activeNetwork', n);
    current.current = settings;
    setCfg(settings);
    stored.current = has;
    lock();
  };

  useEffect(() => {
    run(async () => openNetwork((await read<Network>('activeNetwork')) || 'mainnet'));
    if (Platform.OS === 'ios') {
      void ScreenCapture.enableAppSwitcherProtectionAsync(1).catch(() => {});
    }
    const sub = AppState.addEventListener('change', (state) => {
      if (state === 'background' && !auth.current) {
        lock();
      }
    });
    return () => {
      sub.remove();
    };
  }, []);

  const authenticate = async <T,>(fn: () => Promise<T>): Promise<T> => {
    const token = epoch.current;
    auth.current = true;
    try {
      const result = await fn();
      if (token !== epoch.current || isBackground()) {
        throw new Error('Unlock again to continue.');
      }
      return result;
    } finally {
      auth.current = false;
      if (isBackground()) {
        lock();
      }
    }
  };

  const authorize = async () =>
    (await authenticate(() => unlock(cfg.network))).secret;

  const configure = async (next: Config) => {
    const token = epoch.current;
    const { rpcAuth = '', ...publicCfg } = next;
    await writeRpcAuth(next.network, next.rpc, rpcAuth);
    if (token !== epoch.current || current.current.network !== next.network) {
      throw new Error('Wallet session ended before saving settings.');
    }
    await write('config:' + next.network, publicCfg);
    if (token !== epoch.current || current.current.network !== next.network) return;
    setCfg(next);
    current.current = next;
  };

  const finish = async (p: Profile, secret: Secret) => {
    const token = epoch.current;
    if (await exists(p.account.network)) {
      throw new Error('A wallet already exists on this network.');
    }
    if (token !== epoch.current || isBackground()) {
      throw new Error('Unlock again to continue.');
    }
    try {
      await authenticate(() => store(p, secret, cfg.biometric));
    } catch (err) {
      // If backgrounding interrupted after store() persisted to Keychain, move to locked state
      // instead of stranding the user on Onboarding.
      if (await exists(p.account.network)) {
        if (current.current.network === p.account.network) {
          stored.current = true;
          lock();
        }
        return;
      }
      throw err;
    }
    if (current.current.network !== p.account.network) return;
    stored.current = true;
    if (token !== epoch.current || isBackground()) {
      lock();
      return;
    }
    setSession({ mode: 'open', profile: p });
  };

  const resetWallet = async () => {
    await authorize();
    // Reset includes online permissions/credentials, not just the key store.
    await configure({ ...cfg, rpcAuth: '', addressSyncApproved: undefined });
    await clearVault(cfg.network);
    if (current.current.network === cfg.network) {
      stored.current = false;
      lock();
    }
  };

  const session = epoch.current;
  const alive = () => session === epoch.current;
  const switchNetwork = (n: Network) => {
    if (n !== cfg.network) {
      run(() => openNetwork(n));
    }
  };

  return (
    <SafeAreaView style={{ flex: 1, backgroundColor: c.bg }}>
      <StatusBar
        barStyle={c.bg === '#000000' ? 'light-content' : 'dark-content'}
      />
      <Header network={cfg.network} lock={profile ? lock : undefined} />
      <Notice busy={busy} error={error} />
      <Busy.Provider value={busy}>
        {profile ? (
          <Wallet
            key={revision}
            profile={profile}
            config={cfg}
            alive={alive}
            run={run}
            authorize={authorize}
            configure={configure}
            switchNetwork={switchNetwork}
            protect={async (biometric) => {
              const data = await authenticate(() => unlock(cfg.network));
              await authenticate(() => store(data.profile, data.secret, biometric));
              await configure({ ...cfg, biometric });
            }}
            onResetWallet={resetWallet}
          />
        ) : mode === 'new' ? (
          <Onboarding
            key={revision}
            network={cfg.network}
            finish={finish}
            run={run}
            switchNetwork={switchNetwork}
          />
        ) : (
          <Page>
            <Card>
              <LockKeyhole size={32} color={c.text} />
              <Txt tone="title">
                {mode === 'loading' ? 'Opening wallet' : 'Wallet locked'}
              </Txt>
              <Button
                primary
                title={mode === 'loading' ? 'Open wallet' : 'Unlock wallet'}
                onPress={() =>
                  run(async () => {
                    if (mode === 'loading') {
                      await openNetwork(cfg.network);
                      return;
                    }
                    const data = await authenticate(() => unlock(cfg.network));
                    if (!alive()) throw new Error('Unlock again to continue.');
                    setSession({ mode: 'open', profile: data.profile });
                  })
                }
              />
              <Choices
                items={['mainnet', 'testnet', 'regtest']}
                value={cfg.network}
                set={switchNetwork}
              />
            </Card>
          </Page>
        )}
      </Busy.Provider>
    </SafeAreaView>
  );
}

export default function App() {
  return (
    <SafeAreaProvider>
      <Shell />
    </SafeAreaProvider>
  );
}
