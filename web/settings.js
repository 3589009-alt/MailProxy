'use strict';
const by=id=>document.getElementById(id);
let saved,dirty=false;
function status(text,error=false){by('result').textContent=text;by('result').className=error?'error':''}
async function get(){
 const res=await fetch('/config',{cache:'no-store'});
 if(!res.ok)throw Error('Ошибка чтения настроек · HTTP '+res.status);
 return res.json()
}
const standardPorts=[25,465,587];
function render(data){
 saved=data.config;
 const [address,port]=(saved.values.private_listen||'').split(':');
 const ports=[Number(port),...saved.values.extra_ports];
 by('private_listen').value=address;
 for(const n of standardPorts)by('p'+n).checked=ports.includes(n);
 by('customPort').value=port&&!standardPorts.includes(Number(port))?port:'';
 for(const [k,v] of Object.entries(saved.values)){
  if(k==='private_listen'||k==='extra_ports')continue;
  if(typeof v==='boolean'){by(k).checked=v;continue}
  by(k).value=Array.isArray(v)?v.join('\n'):k==='limit'?v/1048576:(v??"")
 }
 by('portal').textContent='Портал · '+location.origin+'.';
 by('mode').textContent=data.stage?'Тестовый режим':'Пересылка включена';
 by('meta').textContent=[data.host,data.domains.join(', '),'Приём SMTP · '+[data.listen,data.stage?null:data.private,...(data.stage?[]:saved.values.extra_ports.map(n=>address+':'+n))].filter(Boolean).join(' и ')].join('   /   ');
 const h=data.status;
 const l=h?.learning;
 by('learnstate').textContent=!saved.values.learning?'Выключено':!l?.at?'Ожидается синхронизация с Exchange':[
 saved.values.learning_apply?'Оценка включена':'Наблюдение',new Date(l.at*1000).toLocaleString('ru-RU'),Date.now()/1000-l.at>7200?'Данные устарели':'Синхронизация активна','Ящиков проверено · '+l.folders,'Ошибок · '+l.errors,'Отслеживается · '+l.observed,'Признаков писем · '+l.samples,'Реакций · '+l.votes,'Полезные · '+l.good,'Спам · '+l.bad,'Обучено моделей · '+l.ready].join(' / ');
 by('health').textContent=h?['Defender · '+(h.av?'готов':'требует проверки'),'Spamhaus · '+(h.drop?'актуально':'требует проверки'),'Адресов в AD · '+h.aliases,'Сводка · '+new Date(h.at*1000).toLocaleString('ru-RU')].join('    /    '):'Сводка ещё не готова';
 by('fields').disabled=false;dirty=false;by('save').disabled=true;
 status(data.applied===saved.revision?'Настройки применены':'Ожидание подтверждения от службы')
}
async function load(){try{render(await get())}catch(e){status(e.message,true)}}
by('form').oninput=()=>{dirty=true;by('save').disabled=false;status('Есть несохранённые изменения')};
by('cancel').onclick=()=>{if(!dirty||confirm('Отменить изменения?'))load()};
window.addEventListener('beforeunload',event=>{if(dirty){event.preventDefault();event.returnValue=''}});
by('form').onsubmit=async e=>{
 e.preventDefault();if(!saved||!dirty)return;
 const values={};
 for(const [k,v] of Object.entries(saved.values)){
  if(k==='private_listen'||k==='extra_ports')continue;
  const s=by(k).value.trim();
  values[k]=typeof v==='boolean'?by(k).checked:k==="private_listen"?(s||null):Array.isArray(v)?[...new Set(s.split(/\r?\n/).map(x=>x.trim()).filter(Boolean))]:k==='limit'?Math.round(Number(s)*1048576):typeof v==='number'?Number(s):s
 }
 const address=by('private_listen').value.trim();
 const ports=standardPorts.filter(n=>by('p'+n).checked);
 const custom=Number(by('customPort').value);
 if(custom&&standardPorts.includes(custom))return status('Стандартный порт нужно выбрать флажком.',true);
 if(custom)ports.unshift(custom);
 if(address&&!ports.length)return status('Выберите хотя бы один сетевой порт.',true);
 values.private_listen=address?address+':'+ports[0]:null;
 values.extra_ports=address?ports.slice(1):[];
 if(["learning","learning_apply","public_25","require_tls_25","public_465","public_587",'extra_ports','stage','host','domains','listen','private_listen','relay','relay_name','port','peers'].some(k=>JSON.stringify(values[k])!==JSON.stringify(saved.values[k]))&&!confirm((values.stage?'Тестовый режим. Сетевой приём и пересылка будут отключены.':'Рабочий режим. Очередь будет отправляться в Exchange. Сетевой приём · '+(values.private_listen?address+' · '+ports.join(', '):'отключён'))+'\nПрименить изменения SMTP?'))return;
 by('fields').disabled=true;by('save').disabled=true;by('cancel').disabled=true;status('Сохранение…');
 try{
  const res=await fetch('/config',{method:'POST',headers:{'Content-Type':'application/json','X-MailProxy':'1'},body:JSON.stringify({revision:saved.revision,values})});
  const revision=await res.text();
  if(!res.ok)throw Error(res.status===403?'Недостаточно прав':revision||('HTTP '+res.status));
  dirty=false;status('Сохранено. Проверяем применение…');
  for(let i=0;i<8;i++){
   const data=await get();
   if(data.config.revision!==revision){render(data);status('Настройки изменил другой администратор.',true);return}
   if(data.applied===revision){render(data);return}
   await new Promise(resolve=>setTimeout(resolve,2000))
  }
  await load();status('Сохранено. Служба ещё не подтвердила применение.',true)
 }catch(err){status(err.message,true)}
 finally{by('fields').disabled=false;by('save').disabled=!dirty;by('cancel').disabled=false}
};
load();


;(()=>{
 const el=by, panel=el('system'),fields=el('systemFields'),sleep=ms=>new Promise(r=>setTimeout(r,ms));
 let state,busy=false,tab='webPage',ackId=location.hash.match(/^#confirm-([a-f0-9]{32})$/)?.[1];
 panel.addEventListener('input',e=>e.stopPropagation());
 panel.addEventListener('keydown',e=>{if(e.key==='Enter'&&e.target.tagName==='INPUT')e.preventDefault()});
 function notice(s,error=false){el('sysStatus').textContent=s;el('sysStatus').className=error?'error':''}
 async function send(data){
  const res=await fetch('/system',{method:'POST',headers:{'X-MailProxy':'1','Content-Type':'application/json'},body:JSON.stringify(data),cache:'no-store'});
  if(!res.ok)throw Error(res.status===403?'Нужны права администратора сервера или домена.':await res.text());
  const id=await res.text();if(!/^[a-f0-9]{32}$/.test(id))throw Error('Не получен номер операции');
  return id
 }
 async function wait(id,switched=false){
  const end=Date.now()+(switched?130000:60000);
  while(Date.now()<end){
   await sleep(switched?1800:750);
   let r;
   try{r=await fetch('/system/'+id,{cache:'no-store',signal:AbortSignal.timeout(7000)})}
   catch(e){if(switched)continue;throw Error('Нет связи с веб-порталом. Проверьте текущее состояние перед повтором.')}
   if(r.status===202)continue;
   if(!r.ok){if(switched)continue;throw Error('Ошибка проверки • HTTP '+r.status)}
   const reply=await r.json();if(!reply.ok)throw Error(reply.result);
   return reply.result
  }
  throw Error('Нет подтверждения операции. Обновите данные перед повтором.')
 }
 async function request(data){return wait(await send(data))}
 async function run(fn){
  if(busy)return;busy=true;fields.disabled=true;el('sysReload').disabled=true;el('ack').disabled=true;
  notice('Выполняется запрос…');
  try{await fn()}catch(e){notice(e.message,true)}
  finally{busy=false;fields.disabled=!state;el('ack').disabled=false;el('sysReload').disabled=false}
 }
 function choose(id,options,current){
  const select=el(id);select.replaceChildren();
  for(const [text,value] of options)select.add(new Option(text,value));
  if(current!=null)select.value=current
 }
 function detail(service){
  const c=state.certs.find(c=>c.hash===el(service+'Hash').value);
  el(service+'Detail').textContent=c?[c.names.join(', '),c.hash,c.valid?'Действует':'Проверьте срок действия'].join(' · '):'Выберите сертификат'
 }
 function show(s){
  state=s;
  for(const service of ['web','smtp']){
   const hash=service==='web'?s.web.Hash:s.smtp.hash;
   const opts=s.certs.map(c=>[(c.hash===hash?'Сейчас • ':'')+c.subject+' · до '+new Date(c.until).toLocaleDateString('ru-RU')+' · '+c.hash.slice(-10),c.hash]);
   if(!s.certs.some(c=>c.hash===hash))opts.unshift(['Текущий сертификат вне хранилища · '+hash,'']);
   choose(service+'Hash',opts,s.certs.some(c=>c.hash===hash)?hash:'');detail(service);
   el(service+'Hash').onchange=()=>detail(service)
  }
  el('activeWeb').textContent='Сейчас • '+s.web.Url+' · '+s.web.Endpoint;
  el('webName').value=s.web.Dns;el('webPort').value=s.web.Port;choose('webAddress',s.ips.map(x=>[x,x]),s.web.Endpoint.split(':')[0]);
  el('activeSmtp').textContent='SMTP • '+s.hostName+' · '+s.smtp.subject+' · до '+new Date(s.smtp.until).toLocaleDateString('ru-RU');
  el('bundleName').value=s.web.Dns;choose('dnsZone',s.zones.map(z=>[z,z]));
 }
 async function reload(){show(await request({op:'state'}));notice('Настройки сервера загружены');if(tab==='dnsPage')await dns(false)}
 async function dns(single){
  const zone=el('dnsZone').value,name=single?(el('dnsName').value.trim()||'@'):'';
  el('dnsRows').replaceChildren();el('dnsTime').textContent='';
  const r=await request({op:'dns',zone,name,type:el('dnsType').value});
  for(const x of r.records){
   const row=el('dnsRows').insertRow();
   for(const v of [x.name,x.type,x.value,x.ttl??'—'])row.insertCell().textContent=v
  }
  el('dnsTime').textContent=r.zone+' · '+new Date().toLocaleString('ru-RU');notice('Ответов • '+r.records.length)
 }
 function select(id){
  tab=id;
  for(const b of panel.querySelectorAll('[data-tab]')){
   const active=b.dataset.tab===id;el(b.dataset.tab).hidden=!active;b.setAttribute('aria-pressed',String(active))
  }
  if(id==='dnsPage')run(()=>dns(false))
 }
 for(const b of panel.querySelectorAll('[data-tab]'))b.onclick=()=>select(b.dataset.tab);
 el('sysReload').onclick=()=>run(reload);
 el('dnsAll').onclick=el('dnsZone').onchange=()=>run(()=>dns(false));
 el('dnsOne').onclick=()=>run(()=>dns(true));
 el('applySmtp').onclick=()=>{
  const hash=el('smtpHash').value;
  if(!hash||hash===state.smtp.hash)return notice('Выберите другой сертификат',true);
  if(confirm('Перезапустить SMTP с сертификатом '+hash+'?'))run(async()=>{
   await request({op:'smtp',hash,previous:state.smtp.hash,hostName:state.hostName});await reload();notice('Сертификат SMTP обновлён')
  })
 };
 el('importCert').onclick=()=>{
  const file=el('bundle').files[0];
  if(!file||file.size>1048576||!el('unlock').value)return notice('Нужны файл до 1 МиБ и его пароль.',true);
  if(!confirm('Импортировать сертификат в хранилище шлюза?'))return;
  run(async()=>{
   try{
    const pfx=await new Promise((ok,fail)=>{const reader=new FileReader();reader.onload=()=>ok(reader.result.split(',')[1]);reader.onerror=()=>fail(Error('Ошибка чтения файла'));reader.readAsDataURL(file)});
    const task=send({op:'import',name:el('bundleName').value.trim(),exportable:el('forSmtp').checked,pfx,password:el('unlock').value});
    el('unlock').value='';const hash=await wait(await task);
    await reload();notice('Импортирован сертификат '+hash)
   }finally{el('unlock').value='';el('bundle').value='';el('forSmtp').checked=false}
  })
 };
 el('applyWeb').onclick=()=>{
  if(dirty)return notice('Сначала сохраните или отмените изменения настроек шлюза.',true);
  const name=el('webName').value.trim().toLowerCase(),port=el('webPort').value,address=el('webAddress').value,hash=el('webHash').value;
  if(!/^[a-z0-9.-]+\.[a-z][a-z0-9-]*$/.test(name)||!hash||!address)return notice('Проверьте DNS-имя, адрес и сертификат.',true);
  const url='https://'+name+':'+port+'/settings';
  if(!confirm('Перезапустить портал на '+url+' с сертификатом '+hash+'? Откройте ссылку после перезапуска и подтвердите доступ за 90 секунд.'))return;
  run(async()=>{
   const id=await send({op:'https',name,port,address,hash,previous:state.web});
   el('nextUrl').href=url+'#confirm-'+id;el('nextUrl').textContent=url;
   el('handover').hidden=false;notice('Перезапуск веб-портала…');
   try{await wait(id,true);notice('Новая привязка подтверждена')}
   finally{el('handover').hidden=true}
  })
 };
 el('ack').onclick=()=>run(async()=>{
   await request({op:'confirm',id:ackId});el('approve').hidden=true;
   history.replaceState(null,'',location.pathname);
   await wait(ackId);await reload();notice('Новая привязка HTTPS подтверждена')
 });
 select(tab);
 if(ackId){el('approve').hidden=false;panel.scrollIntoView();notice('Подтвердите доступ к '+location.origin)}
 else run(reload)
})();
