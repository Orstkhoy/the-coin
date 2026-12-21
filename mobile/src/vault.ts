import * as Keychain from 'react-native-keychain';
import AsyncStorage from '@react-native-async-storage/async-storage';
import { Network, Profile, Secret, Signed } from './engine';

export type Config = {
  network: Network;
  explorer: string;
  rpc: string;
  rpcAuth?: string;
  biometric: boolean;
};

export const MAINNET = 'https://the-coin-mainnet-production.up.railway.app';

export const defaults: Config = {
  network: 'mainnet',
  explorer: MAINNET,
  rpc: '',
  rpcAuth: '',
  biometric: true,
};

export type Receipt = Signed & {
  psbt: string;
  changeIndex: number;
};

const service = (net: Network) => 'org.thecoin.wallet.' + net;
const rpcAuthService = (net: Network) => 'org.thecoin.wallet.rpc.' + net;

export async function readRpcAuth(net: Network): Promise<string> {
  try {
    const res = await Keychain.getGenericPassword({ service: rpcAuthService(net) });
    return res ? res.password : '';
  } catch {
    return '';
  }
}

export async function writeRpcAuth(net: Network, auth: string): Promise<void> {
  const trimmed = auth.trim();
  if (!trimmed) {
    await Keychain.resetGenericPassword({ service: rpcAuthService(net) });
    return;
  }
  await Keychain.setGenericPassword('rpc', trimmed, {
    service: rpcAuthService(net),
    accessible: Keychain.ACCESSIBLE.WHEN_PASSCODE_SET_THIS_DEVICE_ONLY,
    storage: Keychain.STORAGE_TYPE.AES_GCM,
  });
}

export async function read<T>(key: string): Promise<T | null> {
  const value = await AsyncStorage.getItem(key);
  return value ? JSON.parse(value) : null;
}

export async function write(key: string, value: unknown): Promise<void> {
  await AsyncStorage.setItem(key, JSON.stringify(value));
}

export const exists = (n: Network) =>
  Keychain.hasGenericPassword({ service: service(n) });

export async function clearVault(n: Network): Promise<void> {
  await Keychain.resetGenericPassword({ service: service(n) });
  await Keychain.resetGenericPassword({ service: rpcAuthService(n) });
  const keys = await AsyncStorage.getAllKeys();
  const prefix = 'wallet:' + n + ':';
  const toRemove = keys.filter((k) => k.startsWith(prefix));
  if (toRemove.length) {
    await AsyncStorage.multiRemove(toRemove);
  }
}

export async function unlock(
  n: Network,
): Promise<{ profile: Profile; secret: Secret }> {
  const result = await Keychain.getGenericPassword({
    service: service(n),
    authenticationPrompt: { title: 'Unlock COIN wallet' },
  });
  if (!result) {
    throw new Error('No wallet stored for this network.');
  }
  return JSON.parse(result.password);
}

export async function store(
  profile: Profile,
  secret: Secret,
  biometric: boolean,
): Promise<void> {
  if (!(await Keychain.isPasscodeAuthAvailable())) {
    throw new Error('Set a device passcode or PIN before creating this wallet.');
  }
  const result = await Keychain.setGenericPassword(
    'wallet',
    JSON.stringify({ profile, secret }),
    {
      service: service(profile.account.network),
      accessible: Keychain.ACCESSIBLE.WHEN_PASSCODE_SET_THIS_DEVICE_ONLY,
      accessControl: biometric
        ? Keychain.ACCESS_CONTROL.BIOMETRY_CURRENT_SET_OR_DEVICE_PASSCODE
        : Keychain.ACCESS_CONTROL.DEVICE_PASSCODE,
      storage: Keychain.STORAGE_TYPE.AES_GCM,
      authenticationPrompt: { title: 'Protect COIN wallet' },
    },
  );
  if (!result) {
    throw new Error('Could not protect this wallet in device storage.');
  }
}

export const keyFor = (p: Profile) =>
  'wallet:' +
  p.account.network +
  ':' +
  p.account.policy_template +
  ':' +
  p.account.policy_keys.join(',');
