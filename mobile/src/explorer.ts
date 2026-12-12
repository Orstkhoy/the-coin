import {Account,Activity,Address,addresses,engine,Utxo} from './engine';
import {Config} from './vault';

export function endpoint(value:string){
  const u=new URL(value.trim());
  if(u.protocol!=='https:'||u.username||u.password||u.search||u.hash)throw new Error('Enter an HTTPS endpoint without credentials, query, or fragment.');
  return u.toString().replace(/\/$/,'');
}
function id(value:unknown):string{
  if(typeof value!=='string'||!/^[0-9a-f]{64}$/.test(value))throw new Error('Invalid transaction or block hash.');
  return value;
}
function integer(value:unknown,min=0):number{
  if(typeof value!=='number'||!Number.isSafeInteger(value)||value<min)throw new Error('Node returned an invalid amount or height.');
  return value;
}
async function request(url:string,body?:object,text=false){
  const controller=new AbortController();
  const timer=setTimeout(()=>controller.abort(),18000);
  try{
    const response=await fetch(url,{method:body?'POST':'GET',signal:controller.signal,headers:body?{'Content-Type':'application/json'}:{},body:body?JSON.stringify(body):undefined});
    if(!response.ok)throw new Error('Node request failed ('+response.status+').');
    const raw=await response.text();
    if(raw.length>12_000_000)throw new Error('Node response is too large.');
    return text?raw.trim():JSON.parse(raw);
  }finally{clearTimeout(timer);}
}
async function rpc(c:Config,method:string,params:unknown[]){
  const response=await request(endpoint(c.rpc),{jsonrpc:'2.0',id:1,method,params});
  if(response.error)throw new Error('Node rejected '+method+': '+String(response.error.message||response.error));
  return response.result;
}
const api=(c:Config,path:string)=>request(endpoint(c.explorer)+'/api/'+path);
export async function connect(c:Config){
  const [status,params,fees,local]=await Promise.all([api(c,'status'),api(c,'network-params'),api(c,'fee-estimates'),
    engine<{currency:{magic_hex:string;bech32_hrp:string}}>('network',{network:c.network})]);
  if(status.network?.toLowerCase()!==c.network||params.currency?.network!==c.network||params.currency?.magic_hex!==local.currency.magic_hex||params.currency?.bech32_hrp!==local.currency.bech32_hrp)throw new Error('Explorer network parameters do not match this wallet.');
  if(c.rpc && (await rpc(c,'getblockchaininfo',[])).chain!==c.network)throw new Error('RPC network mismatch.');
  return {height:integer(status.height),rate:integer(fees['3'],1)};
}
async function raw(c:Config,txid:string):Promise<string>{
  id(txid);
  const hex=c.rpc?await rpc(c,'getrawtransaction',[txid,false]):await request(endpoint(c.explorer)+'/api/tx/'+txid+'/hex',undefined,true);
  if(typeof hex!=='string'||!/^([a-f0-9]{2})+$/i.test(hex))throw new Error('Invalid parent transaction.');
  return hex;
}
export async function broadcast(c:Config,tx:{hex:string;txid:string}){
  await connect(c);
  const result=c.rpc?await rpc(c,'sendrawtransaction',[tx.hex]):(await request(endpoint(c.explorer)+'/api/tx',{tx:tx.hex})).txid;
  if(result!==tx.txid)throw new Error('Broadcast response differs from the local COIN transaction ID. Check Activity before retrying.');
}
export async function inspectTx(c:Config,txid:string){
  const tx=await api(c,'tx/'+id(txid));
  if(tx.txid!==txid)throw new Error('Explorer returned another transaction.');
  let txHex:string|null=null;
  try{
    const fetched=await request(endpoint(c.explorer)+'/api/tx/'+txid+'/hex',undefined,true);
    if(typeof fetched==='string'&&/^([a-f0-9]{2})+$/i.test(fetched))txHex=fetched;
  }catch{
    // Fall back gracefully if the hex endpoint is unavailable
  }
  if(txHex!==null){
    const local=await engine<{txid:string;spent:string[]}>('transaction',{hex:txHex});
    if(local.txid!==txid)throw new Error('Transaction hex does not match expected COIN transaction ID.');
  }
  let proof:boolean|null=null;
  let confirmations=integer(tx.confirmations);
  let proofMessage='No inclusion proof yet';
  if(tx.spv_proof){
    const status=await api(c,'status');
    const tipHeight=integer(status.height),blockHeight=integer(tx.block_height);
    const session=await engine<number>('proofStart',{network:c.network,tipHeight,tipHash:id(status.best_hash),blockHeight,blockHash:id(tx.block_hash)});
    try {
      for(let from=0;from<=tipHeight;){
        const count=Math.min(512,tipHeight-from+1);
        const page=await api(c,'headers?from='+from+'&count='+count);
        if(page.from!==from||!Array.isArray(page.headers)||page.headers.length!==count)throw new Error('Incomplete header page.');
        from=await engine<number>('proofPage',{session,from,headers:page.headers});
      }
      proof=await engine<boolean>('proof',{session,txid,proof:tx.spv_proof});
      proofMessage=proof?'Merkle inclusion verified from network genesis to the reported tip':'Invalid inclusion proof';
      if(proof)confirmations=tipHeight-blockHeight+1;
    } catch(e) {
      proofMessage='Header verification unavailable: '+(e instanceof Error?e.message:String(e));
    } finally {await engine('proofCancel',{session}).catch(()=>{});}
  }
  return {txid,proof,proofMessage,status:String(tx.status),confirmations,block:tx.block_hash as string|undefined,memos:(tx.memos||[]) as string[]};
}
export type Snapshot={utxos:Utxo[];activity:Activity[];height:number;rate:number;receive:number;change:number;usedReceive:number;usedChange:number};
export async function discover(c:Config,account:Account,fixed:boolean,active:()=>boolean):Promise<Snapshot>{
  const {height,rate}=await connect(c);
  const check=()=>{if(!active())throw new Error('Wallet session ended.');};
  const activity=new Map<string,Activity>(),all=new Map<string,Utxo>(),parents=new Map<string,Promise<string>>();
  const parent=(txid:string)=>{if(!parents.has(txid))parents.set(txid,raw(c,txid));return parents.get(txid)!;};
  const scan=async(d:Address)=>{
    check();
    const prefix='address/'+encodeURIComponent(d.address);
    const [utxos,txs]=await Promise.all([api(c,prefix+'/utxo'),api(c,prefix+'/txs')]);
    if(!Array.isArray(utxos)||!Array.isArray(txs))throw new Error('Invalid address response.');
    for(const t of txs){
      const txid=id(t.txid);const prev=activity.get(txid);
      activity.set(txid,{...t,txid,net_units:integer(t.net_units,-Number.MAX_SAFE_INTEGER)+(prev?.net_units||0)});
    }
    for(const u of utxos){
      if(u.scriptpubkey!==d.script||u.status?.confirmed!==true||typeof u.spendable!=='boolean')throw new Error('Invalid UTXO ownership or status.');
      const txid=id(u.txid),vout=integer(u.vout);const op=txid+':'+vout;
      if(all.has(op))throw new Error('Duplicate UTXO.');
      all.set(op,{txid,vout,value:integer(u.value),height:integer(u.status.block_height),is_coinbase:u.is_coinbase===true,spendable:u.spendable,address:d.address,is_change:d.change,index:d.index,raw_tx_hex:await parent(txid)});
    }
    return utxos.length>0||txs.length>0;
  };
  const cursors=[account.next_receive_index,account.next_change_index];
  const usedCursors=[0,0];
  for(const branch of (fixed?[0]:[0,1])){
    let start=0,end=fixed?1:cursors[branch]+20;
    while(start<end){
      check();
      const batch=await addresses(account,branch===1,start,Math.min(4,end-start));
      const used=await Promise.all(batch.map(scan));
      for(let j=0;j<used.length;j++)if(used[j]&&!fixed){
        usedCursors[branch]=start+j+1;
        cursors[branch]=Math.max(cursors[branch],start+j+1);end=cursors[branch]+20;
      }
      start+=batch.length;
    }
  }
  for(const tx of activity.values())if(!tx.confirmed){
    const detail=await engine<{txid:string;spent:string[]}>('transaction',{hex:await parent(tx.txid)});
    if(detail.txid!==tx.txid)throw new Error('Mempool transaction ID mismatch.');
    for(const op of detail.spent){const u=all.get(op);if(u)u.spendable=false;}
  }
  check();
  return {rate,height,utxos:[...all.values()],receive:cursors[0],change:cursors[1],usedReceive:usedCursors[0],usedChange:usedCursors[1],activity:[...activity.values()].sort((a,b)=>(b.timestamp||0)-(a.timestamp||0))};
}
