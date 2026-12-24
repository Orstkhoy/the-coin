import * as Keychain from 'react-native-keychain';
import AsyncStorage from '@react-native-async-storage/async-storage';
import { Network, Profile, Secret, Signed } from './engine';

export type Config = {
  network: Network;
  explorer: string;
  rpc: string;
  rpcAuth?: string;
  biometric: boolean;
  // Approval belongs to this public wallet account and its exact endpoints.
  addressSyncApproved?: string;
};

export const MAINNET = 'https://the-coin-mainnet-production.up.railway.app';

export const defaults: Config = {
  network: 'mainnet',
  explorer: MAINNET,
  rpc: '',
  rpcAuth: '',
  biometric: true,
};

export function addressSyncKey(c: Config, p: Profile): string {
  return JSON.stringify([c.network, c.explorer, c.rpc, keyFor(p)]);
}

export function canSyncAddresses(c: Config, p: Profile): boolean {
  return !!c.explorer && c.addressSyncApproved === addressSyncKey(c, p);
}

export type Receipt = Signed & {
  psbt: string;
  changeIndex: number;
};

const service = (net: Network) => 'org.thecoin.wallet.' + net;
const rpcAuthService = (net: Network) => 'org.thecoin.wallet.rpc.' + net;

export async function readRpcAuth(net: Network, rpc: string): Promise<string> {
  if (!rpc) return '';
  try {
    const res = await Keychain.getGenericPassword({ service: rpcAuthService(net) });
    if (!res) return '';
    // Older unbound Keychain strings cannot prove which endpoint they belong
    // to (e.g. configuration may have failed halfway through an endpoint change).
    // Ask the user to enter those credentials again rather than sending them.
    const value = JSON.parse(res.password);
    return value.rpc === rpc && typeof value.auth === 'string' ? value.auth : '';
  } catch {
    return '';
  }
}

export async function writeRpcAuth(net: Network, rpc: string, auth: string): Promise<void> {
  const trimmed = auth.trim();
  if (!rpc || !trimmed) {
    await Keychain.resetGenericPassword({ service: rpcAuthService(net) });
    return;
  }
  const saved = await Keychain.setGenericPassword('rpc', JSON.stringify({ rpc, auth: trimmed }), {
    service: rpcAuthService(net),
    accessible: Keychain.ACCESSIBLE.WHEN_PASSCODE_SET_THIS_DEVICE_ONLY,
    storage: Keychain.STORAGE_TYPE.AES_GCM,
  });
  if (!saved) throw new Error('Could not protect RPC credentials in device storage.');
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
  if (await exists(n)) throw new Error('Could not remove the wallet from device storage.');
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
