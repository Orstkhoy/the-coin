import {requireNativeModule} from 'expo';
const module = requireNativeModule<{call(request:string):Promise<string>}>('CoinEngine');
export async function engine<T>(op:string,args:object={}):Promise<T>{
  const envelope=JSON.parse(await module.call(JSON.stringify({...args,op})));
  if ('error' in envelope) throw new Error(envelope.error);
  return envelope.value;
}
export type Network='mainnet'|'testnet'|'regtest';
export type Scheme='segwit'|'taproot'|'nested'|'legacy';
export type Kind='seed'|'wif'|'watch'|'ledger'|'policy';
export type Account={network:Network;name:string;xpub:string|null;policy_template:string;policy_keys:string[];
  fingerprint:string|null;derivation_path:string|null;ledger_hmac_hex:string|null;next_receive_index:number;next_change_index:number;};
export type Secret={phrase:string;passphrase:string}|{wif:string}|Record<string,never>;
export type Profile={account:Account;kind:Kind;deviceId?:string;scheme:Scheme};
export type Address={address:string;index:number;change:boolean;script:string;path:string|null};
export type Utxo={txid:string;vout:number;value:number;height:number;is_coinbase:boolean;spendable:boolean;availability_known:boolean;confirmations:number;address:string;is_change:boolean;index:number;raw_tx_hex:string};
export type Activity={txid:string;net_units:number;confirmed:boolean;block_height:number|null;timestamp:number|null;confirmations:number;memo:string|null;rbf:boolean};
export type Review={inputs:{txid:string;vout:number;value:number|null}[];outputs:{address:string;value:number;script:string}[];total_in:number;fee:number|null;psbt_v0_base64:string;psbt_v2_base64:string};
export type Signed={txid:string;hex:string;vsize:number};
export function coins(units:number){const digits=Math.abs(units).toString().padStart(9,'0'); return (units<0?'−':'')+digits.slice(0,-8)+'.'+digits.slice(-8);}
export const addresses=(account:Account,change:boolean,start:number,count=1)=>engine<Address[]>('addresses',{account,change,start,count});

