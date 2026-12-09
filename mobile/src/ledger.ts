import {PermissionsAndroid,Platform} from 'react-native';
import BleTransport from '@ledgerhq/react-native-hw-transport-ble';
import {Buffer} from 'buffer';
import {Account,engine,Network,Scheme} from './engine';
export async function scan(onDevice:(id:string,name:string)=>void,onError:(e:Error)=>void){
  if(Platform.OS==='android'){
    const p=PermissionsAndroid.PERMISSIONS;
    const permissions=Number(Platform.Version)>=31?[p.BLUETOOTH_SCAN,p.BLUETOOTH_CONNECT]:[p.ACCESS_FINE_LOCATION];
    const result=await PermissionsAndroid.requestMultiple(permissions);
    if(permissions.some(k=>result[k]!=='granted'))throw new Error('Bluetooth permission is required.');
  }
  return BleTransport.listen({next:event=>{if(event.type==='add')onDevice(event.descriptor.id,event.descriptor.name||'Ledger');},error:onError,complete(){}});
}
type Frame<T>={apdu:string}|{result:T};
export async function ledger<T>(id:string,command:string,args:object={}):Promise<T>{
  const transport=await BleTransport.open(id);
  let started=false;
  try {
    let frame=await engine<Frame<T>>('ledgerStart',{...args,command});
    started=true;
    while('apdu' in frame){
      const response=await transport.exchange(Buffer.from(frame.apdu,'hex'));
      frame=await engine<Frame<T>>('ledgerStep',{response:response.toString('hex')});
    }
    return frame.result;
  }finally{if(started)await engine('ledgerCancel');await transport.close();}
}
export async function pair(id:string,scheme:Scheme,network:Network,index:number){
  if(scheme==='legacy')throw new Error('Legacy COIN spends require COIN-aware Ledger firmware. Choose SegWit or Taproot.');
  const purpose={segwit:84,taproot:86,nested:49,legacy:44}[scheme];
  const path=purpose+"'/" +(network==='mainnet'?0:1)+"'/"+index+"'";
  const fp=await ledger<string>(id,'fingerprint');
  const xpub=await ledger<string>(id,'xpub',{path:'m/'+path});
  const account=await engine<Account>('account',{kind:'ledger',network,scheme,xpub:'['+fp+'/'+path+']'+xpub});
  account.ledger_hmac_hex=await ledger<string>(id,'register',{account});
  await ledger(id,'address',{account,index:0,change:false});
  return account;
}

