'use strict';
const el=id=>document.getElementById(id);
const labels={queued:'В очереди',held:'Карантин',failed:'Ошибка',blocked:'Заблокировано',delivered:'Передано',stage:'Тест'};
const dates=t=>new Date(t*1000).toLocaleString('ru-RU',{timeZone:'Europe/Moscow'});
const add=(parent,type,content)=>{const n=document.createElement(type);n.textContent=content;parent.append(n);return n};
let data,filter='';
async function load(){
try{
const r=await fetch('/snapshot',{cache:'no-store'});if(!r.ok)throw Error(r.status);
data=await r.json();el('info').textContent='Версия '+data.version+' · '+dates(data.at)+' МСК · '+(data.stage?'Тестовый приём':'Доставка на '+data.server);
el('stats').replaceChildren();for(const [k,v] of Object.entries(labels)){const b=add(el('stats'),'button',v+' · '+(data.stats[k]||0));b.onclick=()=>{filter=k;show()}}
const warn=Date.now()/1000-data.at>120;el('health').className=warn||!data.av||!data.drop||!data.domains||!data.aliases?'warn':'';
el('health').textContent=(warn?'Проверьте службу. Данные устарели. ':'')+'Defender '+(data.av?'✓':'!')+' · Spamhaus '+(data.drop?'✓':'!')+' · Временные домены '+(data.domains?'✓':'!')+' · Адресов AD '+data.aliases+' · Порог '+data.threshold;
el('events').replaceChildren();add(el('events'),'p','Блокировки: '+(data.denied.join(', ')||'нет'));for(const s of data.actions)add(el('events'),'p',s);show()
}catch(e){el('health').textContent='Ошибка обновления — '+e.message}}
function show(){
if(!data)return;
const q=el('query').value.toLowerCase(),root=el('entries');root.replaceChildren();
const rows=data.jobs.filter(j=>(!filter||filter===j.status)&&[j.from,...j.to,j.id,j.ip,j.subject].join(' ').toLowerCase().includes(q));
el('summary').textContent=(labels[filter]||'Все статусы')+' · '+rows.length+' записей в выборке. Показано до 150.';
for(const j of rows.slice(0,150)){
const a=add(root,'article','');a.className=j.status;
const h=add(a,'header','');add(h,'b',labels[j.status]+' · '+j.score+' баллов');add(h,'small',dates(j.created));
add(a,'h2',j.subject);add(a,'p',(j.from||'<>')+' → '+j.to.join(', '));add(a,'p',j.reasons.join(' · '));add(a,'code',j.auth);add(a,'p',j.detail);add(a,'small',j.id+' · '+j.ip+' · Попыток '+j.tries+(j.next&&j.status==='queued'?' · Повтор '+dates(j.next):''));
if(Date.now()/1000-data.at>120)continue;
const actions=add(a,'div','');actions.className='row';
function act(cmd,title){
const b=add(actions,'button',title);b.onclick=async()=>{if(!confirm(title+'?\n'+j.subject+'\n'+j.id))return;b.disabled=true;
try{const r=await fetch('/action/'+cmd+'/'+j.id,{method:'POST',headers:{'X-MailProxy':'1'}});if(!r.ok)throw Error(r.status);actions.textContent='Команда принята. Результат появится в истории.';setTimeout(load,11500)}catch(e){b.disabled=false;alert('Ошибка '+e.message)}}}
if(j.status==='queued')act('retry','Повторить сейчас');
if(['held','failed','stage'].includes(j.status)){if(!data.stage)act('release','Проверить и выпустить');act('discard','Удалить тело письма')}
if(j.from){if(data.denied.includes(j.from.toLowerCase()))act('unlist','Снять блокировку');else act('deny','Блокировать адрес отправителя')}
}}
el('refresh').onclick=load;el('query').oninput=show;el('reset').onclick=()=>{el('query').value='';filter='';show()};load();
