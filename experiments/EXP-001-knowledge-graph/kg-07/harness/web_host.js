// web.run host, v1. Never pass the local verification key to a provider.
function sha256(text) {
  const raw = encodeURIComponent(text).replace(/%([a-f0-9]{2})/gi, (_, x) => String.fromCharCode(parseInt(x,16)));
  const h=[], k=[];
  for(let p=2;k.length<64;p++){
    let prime=true;for(let j=2;j*j<=p;j++)if(p%j===0)prime=false;
    if(!prime)continue;
    if(h.length<8)h.push(Math.sqrt(p)*2**32|0);
    k.push(Math.cbrt(p)*2**32|0);
  }
  const w=[];
  for(let j=0;j<raw.length;j++)w[j>>2]|=raw.charCodeAt(j)<<((3-j%4)*8);
  w[raw.length>>2]|=128<<((3-raw.length%4)*8);
  w[(((raw.length+8)>>6)<<4)+15]=raw.length*8;
  const r=(x,n)=>(x>>>n)|(x<<(32-n));
  for(let j=0;j<w.length;j+=16){
    let [a,b,c,d,e,f,g,i]=h;
    let t=Array.from({length:16},(_,l)=>w[j+l]|0);
    for(let l=0;l<64;l++){
      let u=t[l-15],v=t[l-2];
      if(l>=16)t.push((t[l-16]+(r(u,7)^r(u,18)^u>>>3)+t[l-7]+(r(v,17)^r(v,19)^v>>>10))|0);
      let s=i+(r(e,6)^r(e,11)^r(e,25))+((e&f)^(~e&g))+k[l]+t[l];
      let m=(r(a,2)^r(a,13)^r(a,22))+((a&b)^(b&c)^(a&c));
      [a,b,c,d,e,f,g,i]=[(s+m)|0,a,b,c,(s+d)|0,e,f,g];
    }
    [a,b,c,d,e,f,g,i].forEach((x,l)=>h[l]=(h[l]+x)|0);
  }
  return h.map(x=>(x>>>0).toString(16).padStart(8,'0')).join('');
}
function parseHits(raw, r, key) {
  const items=[];
  const error=typeof raw!=='string'||!raw.trim()||/^(error|internal error|too many requests|rate limit)/i.test(raw);
  if(!error){
    const canon=s=>s.toLowerCase().replace(/ё/g,'е').replace(/[^а-яa-z0-9]+/gi,'');
    const [,title,term]=r.q.match(/^ООО "(.*)" (.+)$/);
    const word=canon(term.split(' ')[0]).slice(0,7);
    for(const section of raw.split(/\n-{12,}\n/).slice(0,10)){
      let m=section.match(/^(.*?) \((https:\/\/[^\n ]+)\)\s*\n/m);
      if(!m) continue;
      const txt=canon(section.replace(m[2],''));
      items.push({url:m[2],rank:raw.split(section)[0].split(/\n-{12,}\n/).length,
        identity_marker:new RegExp('(?:^|\\D)'+key+'(?!\\d)').test(section.replace(m[2],'')),
        title_match:txt.includes(canon(title)),official_marker:/официальн\w*[^а-я]*сайт|официальный сайт|реквизиты|о компании|контакты/iu.test(section),
        term_marker:txt.includes(word)});
    }
  }
  return {id:r.id,items,error:error?'PROVIDER_FAILURE':null,sha256:typeof raw==='string'?sha256(raw):null};
}
function parsePage(raw, r, key) {
  const view=typeof raw==="string"?raw:"";
  const m=view.match(/\((https:\/\/[^ \n]+)\)\s*\n/);
  const final=m?m[1]:null;
  const error=!final||/(?:blocked by robots|internal error|access denied|authenticat|forbidden|cannot open|unsafe to open|requires login|captcha|ошибка доступа|доступ запрещ|копирование запрещ)/iu.test(view);
  let fragment="";
  if(!error&&!r.discovery){
    const signal=/(?:1[сc][ :.-]*)?\bERP\b|\bMES\b|ЧПУ|пятиосев|фрезер|собственн[а-я]* производств|металлообрабат|корпоративн[а-я]* ПО/iu;
    for(const line of view.split("\n")){
      if(!/^L\d+\s*[:：]/.test(line)) continue;
      const value=line.replace(/^L\d+\s*[:：]\s*/,"").replace(/【.*?】/gu," ").replace(/\s+/gu," ").trim();
      if(!signal.test(value)||/@|(?:\d[-\s()+.]*){6}|телефон|тел\.|директор|адрес|имя|контакты|почта|whatsapp|e-mail|https?:\/\/|[<>]/iu.test(value))continue;
      const tokens=value.split(" ");
      const pos=Math.max(0,tokens.findIndex(x=>signal.test(x))-6);
      fragment=tokens.slice(pos,pos+20).join(" ").slice(0,220);
      if(signal.test(fragment))break;
      fragment="";
    }
  }
  return {id:r.id,final,error,fragment,view_hash:view?sha256(view):null,
    identity_marker:!error&&new RegExp('(?:^|\\D)'+key+'(?!\\d)').test(view)};
}
async function searchOne(call,r,key) {
  let raw=null;
  try{raw=await call({search_query:[{q:r.q}],response_length:"short"})}catch{}
  return parseHits(raw,r,key);
}
async function openOne(call,r,key) {
  let raw=null;
  try{raw=await call({open:[{ref_id:r.url}],response_length:"short"})}catch{}
  return parsePage(raw,r,key);
}
