'use strict';
const by=id=>document.getElementById(id);
let saved,dirty=false;
function status(text,error=false){by('result').textContent=text;by('result').className=error?'error':''}
async function get(){
 const res=await fetch('/config',{cache:'no-store'});
 if(!res.ok)throw Error('Ошибка чтения настроек · HTTP '+res.status);
 return res.json()
}
function render(data){
 saved=data.config;
 for(const [k,v] of Object.entries(saved.values)){
  if(k==='stage'){by(k).checked=v;continue}
  by(k).value=Array.isArray(v)?v.join('\n'):k==='limit'?v/1048576:(v??"")
 }
 by('portal').textContent='Портал · '+location.origin+'.';
 by('mode').textContent=data.stage?'Тестовый режим':'Пересылка включена';
 by('meta').textContent=[data.host,data.domains.join(', '),'Приём SMTP · '+[data.listen,data.stage?null:data.private].filter(Boolean).join(' и ')].join('   /   ');
 const h=data.status;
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
  const s=by(k).value.trim();
  values[k]=k==="stage"?by(k).checked:k==="private_listen"?(s||null):Array.isArray(v)?[...new Set(s.split(/\r?\n/).map(x=>x.trim()).filter(Boolean))]:k==='limit'?Math.round(Number(s)*1048576):typeof v==='number'?Number(s):s
 }
 if(['stage','host','domains','listen','private_listen','relay','relay_name','port','peers'].some(k=>JSON.stringify(values[k])!==JSON.stringify(saved.values[k]))&&!confirm((values.stage?'Тестовый режим. Сетевой приём и пересылка будут отключены.':'Рабочий режим. Очередь будет отправляться в Exchange. Сетевой приём · '+(values.private_listen||'отключён'))+'\nПрименить изменения SMTP?'))return;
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

