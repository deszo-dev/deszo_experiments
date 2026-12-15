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
