'use strict';
const get=id=>document.getElementById(id), select=s=>document.querySelector(s);
const source='https://raw.githubusercontent.com/ahmedhosny/566-production-brief/feed/report.bin';
const subtle=window.crypto && window.crypto.subtle;
const setupUrl='https://ahmedhosny.github.io/566-production-brief/';
const unsupported='Open this page in an up-to-date version of Safari or Chrome. This browser cannot unpack the encrypted report.';
const message=text=>{get('error').textContent=text};
const supported=window.isSecureContext&&subtle&&window.TextEncoder&&window.DecompressionStream&&Blob.prototype.stream;
function readLink(value){
 try{
  const link=new URL(value.trim());
  if(link.origin!==new URL(setupUrl).origin||link.pathname!==new URL(setupUrl).pathname||
     link.username||link.password||link.search||!/^#[a-zA-Z0-9_-]{43}$/.test(link.hash))return '';
  return link.hash.slice(1);
 }catch{return ''}
}
let deviceLink=readLink(location.href);
let manualSetup=!deviceLink;
if(location.hash)history.replaceState(null,'',location.pathname);
function setup(){
 const needsLink=!deviceLink;
 if(!get('link')){
  if(needsLink)message('Reload this page to see the new device setup.');
  return;
 }
 get('setup').hidden=!needsLink;
 get('link').disabled=!needsLink;
 get('link').required=needsLink;
}
let key=null,last='',url='',busy=false,locking=false;
async function storage(value){
 const db=await new Promise((resolve,reject)=>{
  const req=indexedDB.open('production-brief-566-v1',1);
  req.onupgradeneeded=()=>req.result.createObjectStore('keys');
  req.onblocked=()=>reject(Error('storage'));
  req.onerror=()=>reject(req.error);req.onsuccess=()=>resolve(req.result);
 });
 try{return await new Promise((resolve,reject)=>{
  const tx=db.transaction('keys','readwrite'),s=tx.objectStore('keys');
  const req=value===undefined?s.get('device'):value===null?s.delete('device'):s.put(value,'device');
  tx.oncomplete=()=>resolve(req.result);tx.onabort=()=>reject(tx.error);
 })}finally{db.close()}
}
async function decrypt(bytes,pass,stored){
 const size=new DataView(bytes.buffer).getUint32(28);
 if(size<1000||size>4096)throw Error('format');
 if(!stored){
  const base=await subtle.importKey('raw',new TextEncoder().encode(deviceLink+':'+pass),'PBKDF2',false,['deriveKey']);
  const wrap=await subtle.deriveKey({name:'PBKDF2',salt:bytes.slice(0,16),iterations:1000000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['decrypt']);
  const privateBytes=await subtle.decrypt({name:'AES-GCM',iv:bytes.slice(16,28)},wrap,bytes.slice(32,32+size));
  stored=await subtle.importKey('pkcs8',privateBytes,{name:'RSA-OAEP',hash:'SHA-256'},false,['unwrapKey']);
 }
 const start=32+size;
 const aes=await subtle.unwrapKey('raw',bytes.slice(start,start+384),stored,{name:'RSA-OAEP'},{name:'AES-GCM'},false,['decrypt']);
 const plain=await subtle.decrypt({name:'AES-GCM',iv:bytes.slice(start+384,start+396)},aes,bytes.slice(start+396));
 const blob=await new Response(new Blob([plain]).stream().pipeThrough(new DecompressionStream('gzip'))).blob();
 return [stored,new Blob([blob],{type:'text/html'})];
}
async function load(pass,stored=null){
 if(busy||locking||!supported)return;
 busy=true;
 get('unlock').disabled=true;
 get('refresh').disabled=true;
 message('');
 const status=get('status');
 status.textContent='Checking for updates…';
 if(!last)get('unlock').textContent='Unlocking…';
 let downloaded=false;
 try{
  const r=await fetch(source+'?v='+Date.now(),{cache:'no-store',credentials:'omit',referrerPolicy:'no-referrer'});
  if(!r.ok)throw Error('fetch');
  const bytes=new Uint8Array(await r.arrayBuffer());
  downloaded=true;
  const id=bytes.slice(-16).join('.');
  if(last!==id){
   const [k,blob]=await decrypt(bytes,pass,stored);
   if(locking)return;
   const next=URL.createObjectURL(blob);
   key=k;last=id;
   get('password').value='';
   if(get('link'))get('link').value='';
   deviceLink='';
   const old=url;url=next;
   select('main').hidden=true;select('section').hidden=false;
   select('iframe').src=url;
   if(old)URL.revokeObjectURL(old);
  }
  status.textContent='Checks every 15 min';
  if(pass&&get('remember').checked){
   try{await storage(key)}catch{status.textContent='Unlocked once. Storage unavailable.'}
  }
 }catch{
  status.textContent='Update failed. Showing previous report.';
  if(!last){
   key=null;
   if(manualSetup)deviceLink='';
   setup();
   message(!downloaded?'Report unavailable. Check your connection and try again.':
    stored?'Saved access expired. Use your private setup link and password again.':
    'Unable to unlock. Check your private link and password, then try again.');
  }
 }finally{
  busy=false;get('unlock').disabled=!supported;get('unlock').textContent='Unlock dashboard';
  get('refresh').disabled=false;
 }
}
select('form').onsubmit=e=>{
 e.preventDefault();
 if(!supported||busy||locking)return;
 if(!deviceLink){
  deviceLink=readLink(get('link')?.value||'');
  if(!deviceLink){
   message('Copy the full “Open your dashboard” link from GitHub, including the part after #.');
   get('link')?.focus();
   return;
  }
  get('link').value='';
  setup();
 }
 load(get('password').value);
};
function refresh(){
 if(!busy&&!locking&&key&&last&&!document.hidden)load('',key);
}
get('refresh').onclick=refresh;
get('lock').onclick=async()=>{
 locking=true;key=null;last='';deviceLink='';
 select('iframe').src='about:blank';
 if(url)URL.revokeObjectURL(url);
 select('section').hidden=true;
 select('main').hidden=false;
 get('unlock').disabled=true;
 try{await storage(null)}catch{alert('Clear site data in this browser to forget the saved key.')}
 location.reload();
};
if(!supported){
 get('unlock').disabled=true;
 message(unsupported);
}else{
 setup();
 window.addEventListener('hashchange',()=>{
  const fragment=readLink(location.href);
  if(location.hash)history.replaceState(null,'',location.pathname);
  if(!fragment||busy||locking||key)return;
  deviceLink=fragment;
  manualSetup=false;
  if(get('link'))get('link').value='';
  message('');
  setup();
 });
 storage().then(k=>{
  if(k&&!busy&&!locking&&!key&&!get('password').value&&!get('link')?.value)load('',k);
 }).catch(()=>{
  get('remember').checked=false;get('remember').disabled=true;
  message('Device storage unavailable. You can still unlock with your private setup link and password.');
 });
 setInterval(refresh,900000);
 document.addEventListener('visibilitychange',refresh);
}
