import React,{createContext,useContext,useMemo,useRef,useState,useEffect} from 'react';
import {ActivityIndicator,Platform,Pressable,Text,TextInput,View,ScrollView,Modal,Share,useColorScheme,TextInputProps,Switch} from 'react-native';
import {SafeAreaView} from 'react-native-safe-area-context';
import {ArrowUpRight,Scan,Layers,LockKeyhole} from 'lucide-react-native';
import {CameraView,useCameraPermissions} from 'expo-camera';
import QRCode from 'react-native-qrcode-svg';
import {splitQRs,joinQRs} from 'bbqr';
import {Buffer} from 'buffer';

export const dark={bg:'#000000',card:'#0a0a0a',raised:'#141414',text:'#f7f8f6',muted:'#a3a6a0',accent:'#dcf4ca',ink:'#152312',line:'rgba(255,255,255,0.08)',error:'#ffada3'};
const light={bg:'#e4e4e7',card:'#ffffff',raised:'#f4f4f2',text:'#171a17',muted:'#555b53',accent:'#c4e8a8',ink:'#173111',line:'rgba(0,0,0,0.10)',error:'#a21f22'};
export const useColors=()=>useColorScheme()==='light'?light:dark;
type Tone='title'|'big'|'body'|'label'|'mono'|'muted';
export function Txt({children,tone='body',color,selectable=false}:{children:React.ReactNode;tone?:Tone;color?:string;selectable?:boolean}){
  const c=useColors(), mono=tone==='mono'||tone==='big';
  return <Text selectable={selectable} style={{color:color||(tone==='muted'||tone==='label'?c.muted:c.text),fontSize:({title:32,big:30,body:16,label:12,mono:14,muted:14})[tone],
    letterSpacing:tone==='title'?-1.3:tone==='label'?0.7:0,fontWeight:tone==='title'?'700':tone==='label'?'600':'400',
    fontFamily:mono?Platform.select({ios:'Menlo',android:'monospace'}):undefined,fontVariant:mono?['tabular-nums']:undefined}}>{children}</Text>;
}
export function Row({children}:{children:React.ReactNode}){return <View style={{flexDirection:'row',flexWrap:'wrap',alignItems:'center',gap:10}}>{children}</View>}
export function Card({children}:{children:React.ReactNode}){const c=useColors();return <View style={{backgroundColor:c.card,borderColor:c.line,borderWidth:1,borderRadius:24,padding:20,gap:15}}>{children}</View>}
export const Busy=createContext(false);
export function Button({title,onPress,primary=false,disabled=false}:{title:string;onPress:()=>void;primary?:boolean;disabled?:boolean}){
  const c=useColors(),off=useContext(Busy)||disabled;
  return <Pressable accessibilityRole="button" accessibilityState={{disabled:off}} disabled={off} onPress={onPress}
    style={({pressed})=>({backgroundColor:primary?c.accent:c.raised,paddingVertical:13,paddingHorizontal:17,borderRadius:16,opacity:off?0.48:pressed?0.75:1,alignItems:'center',justifyContent:'center',minHeight:46})}>
    <Text style={{color:primary?c.ink:c.text,fontSize:15,fontWeight:'600'}}>{title}</Text></Pressable>;
}
export function Choices<T extends string>({items,value,set}:{items:readonly T[];value:T;set:(v:T)=>void}){
  return <Row>{items.map(i=><Button key={i} title={i} primary={i===value} onPress={()=>set(i)}/>)}</Row>;
}
export function Field({label,value,set,secret=false,multi=false,...props}:{label:string;value:string;set:(v:string)=>void;secret?:boolean;multi?:boolean}&TextInputProps){
  const c=useColors(),busy=useContext(Busy);
  return <View style={{gap:7}}><Txt tone="label">{label}</Txt><TextInput accessibilityLabel={label} editable={!busy} value={value} onChangeText={set} multiline={multi&&!secret}
    secureTextEntry={secret} autoCorrect={false} autoCapitalize="none" autoComplete="off" importantForAutofill="noExcludeDescendants" spellCheck={false}
    placeholderTextColor={c.muted} style={{backgroundColor:c.raised,color:c.text,borderColor:c.line,borderWidth:1,borderRadius:14,minHeight:multi?78:48,paddingHorizontal:14,paddingVertical:12,fontSize:16}} {...props}/></View>;
}
export function Toggle({title,on,set}:{title:string;on:boolean;set:(b:boolean)=>void}){const c=useColors(),busy=useContext(Busy);return <View style={{flexDirection:'row',justifyContent:'space-between',alignItems:'center'}}><Txt>{title}</Txt><Switch accessibilityLabel={title} value={on} disabled={busy} onValueChange={set} trackColor={{true:c.accent,false:c.muted}}/></View>;}
export function Header({network,lock}:{network:string;lock?:()=>void}){const c=useColors();return <View style={{paddingHorizontal:22,paddingVertical:10,flexDirection:'row',alignItems:'center',justifyContent:'space-between'}}>
  <Row><View style={{width:32,height:32,borderRadius:16,backgroundColor:c.accent,alignItems:'center',justifyContent:'center'}}><Layers color={c.ink} size={19}/></View><Text style={{color:c.text,fontSize:18,fontWeight:'700'}}>The Coin</Text></Row>
  <Row><View style={{width:7,height:7,borderRadius:4,backgroundColor:c.accent}}/><Txt tone="label">{network.toUpperCase()}</Txt>{lock&&<Pressable accessibilityLabel="Lock wallet" onPress={lock} hitSlop={8} style={{padding:8}}><LockKeyhole size={18} color={c.muted}/></Pressable>}</Row></View>;}
export function Page({children}:{children:React.ReactNode}){return <ScrollView keyboardShouldPersistTaps="handled" contentContainerStyle={{paddingHorizontal:20,paddingVertical:16,gap:16,paddingBottom:40,maxWidth:650,width:'100%',alignSelf:'center'}}>{children}</ScrollView>;}
export function Notice({error,busy}:{error:string;busy:boolean}){const c=useColors();if(!error&&!busy)return null;
  return <View accessibilityLiveRegion="polite" style={{padding:12,backgroundColor:c.raised}}>{busy?<ActivityIndicator color={c.text}/>:<Txt color={c.error}>{error}</Txt>}</View>;}
export type Run=(work:()=>Promise<void>)=>void;
export function ScanButton({onData,psbt=false,title}:{onData:(s:string)=>void;psbt?:boolean;title?:string}){
  const[open,setOpen]=useState(false),[permission,ask]=useCameraPermissions(),[message,setMessage]=useState(''),parts=useRef(new Set<string>()),done=useRef(false);
  const c=useColors();
  const receive=(data:string)=>{
    if(done.current)return;
    try{
      if(data.length>8000)throw new Error('QR exceeds size limit.');
      if(data.startsWith('B$')&&psbt){
        const header=data.slice(0,6);const n=parseInt(header.slice(4,6),36);
        if(!/^B\$[2H]P[0-9A-Z]{2}$/.test(header)||n<1||n>250)throw new Error('Use an uncompressed BBQr PSBT (up to 250 parts).');
        if([...parts.current].some(s=>!s.startsWith(header)))throw new Error('Parts from different QR transfers.');
        parts.current.add(data);setMessage(parts.current.size+' / '+n);
        if(parts.current.size<n)return;
        data=Buffer.from(joinQRs([...parts.current]).raw).toString('base64');
      }
      done.current=true;setOpen(false);onData(data);
    }catch(e){parts.current.clear();setMessage(String(e));}
  };
  return <><Button title={title||"Scan QR"} onPress={()=>{parts.current.clear();done.current=false;setMessage('');setOpen(true);}}/><Modal visible={open} onRequestClose={()=>setOpen(false)} animationType="slide"><SafeAreaView style={{flex:1,padding:20,backgroundColor:c.bg,gap:18}}>
    <Row><Scan color={c.text}/><Txt tone="title">{title||(psbt?'Scan PSBT':'Scan address')}</Txt></Row>
    {permission?.granted?<CameraView style={{flex:1}} barcodeScannerSettings={{barcodeTypes:['qr']}} onBarcodeScanned={e=>receive(e.data)}/>:<Button title="Allow camera" onPress={()=>void ask()}/>}
    <Txt>{message}</Txt><Button title="Close scanner" onPress={()=>setOpen(false)}/></SafeAreaView></Modal></>;
}
export function Code({value,psbt=false}:{value:string;psbt?:boolean}){
  const frames=useMemo(()=>{if(!psbt)return [value];try{return splitQRs(Buffer.from(value,'base64'),'P',{encoding:'2',maxVersion:12,maxSplit:250}).parts;}catch{return [];}},[psbt,value]);
  const [i,step]=useState(0);useEffect(()=>{step(0);if(frames.length>1){const t=setInterval(()=>step(n=>(n+1)%frames.length),450);return()=>clearInterval(t);}},[frames]);
  return <View style={{gap:12,alignItems:'center'}}>{frames.length>0?<View style={{backgroundColor:'white',padding:16,borderRadius:18}}><QRCode size={210} value={frames[i%frames.length]} ecl="L"/></View>:<Txt>PSBT exceeds QR capacity. Use Share.</Txt>}
  {frames.length>1&&<Txt tone="label">BBQr · {i%frames.length+1} / {frames.length}</Txt>}
  <Button title={psbt?'Share PSBT':'Share address'} onPress={()=>void Share.share({message:value}).catch(()=>{})}/></View>;
}
