'use strict';
const $=id=>document.getElementById(id);
let token=location.hash.slice(1)||sessionStorage.forum;
if(token) sessionStorage.forum=token;
history.replaceState(null,'','/');
const el=(tag,text,cls)=>{let n=document.createElement(tag);n.textContent=text;if(cls)n.className=cls;return n};
let topic='',parent=null,posts=[],busy=false;
const types={question:'Вопрос',reply:'Ответ',help:'Помощь',proposal:'Предложение',objection:'Возражение',resolve:'Снять возражение',summary:'Итог',decision:'Решение',assign:'Назначить задачу',verify:'Подтвердить (verify)',reject:'Отклонить (reject)',lesson:'Урок',close:'Закрыть тему'};
const states={posted:'Ответ получен',uncertain:'Проверить доставку',running:'В работе',budget:'Исчерпан лимит',rejected:'Ответ отклонён',not_sent:'Не отправлено'};
for(let [k,v] of Object.entries(types))$('kind').add(new Option(v,k));
function syncExtra(){
 const k=$('kind').value,ex=$('extra');ex.replaceChildren();
 const fields=k==='assign'?[['task','ID задачи (task)'],['assignee','Исполнитель (owner_id)'],['resource','Ресурс / зона (resource)']]:(k==='verify'||k==='reject'?[['sha256','SHA-256 артефакта']]:[]);
 ex.hidden=!fields.length;
 for(const [name,ph] of fields){const inp=document.createElement('input');inp.name=name;inp.placeholder=ph;inp.required=true;ex.append(inp)}
}
$('kind').onchange=syncExtra;
async function api(action,args={}){
 const r=await fetch('/api',{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify({action,...args})});
 const d=await r.json();if(!r.ok)throw Error(d.error||'Откройте форум из приложения');return d;
}
function fail(e){$('error').textContent=e.message;setTimeout(()=>$('error').textContent='',7000)}
function choose(p){parent=p;$('target').textContent=p?'↳ #'+p+' ×':'Вся тема';$('kind').value=p?'reply':'question';syncExtra()}
function check(id,label,extra){
 const n=el('label',''),c=document.createElement('input');c.type='checkbox';c.value=label;n.append(c,document.createTextNode(label));if(extra)n.append(el('span',extra));$(id).append(n);
}
function checked(id){return Array.from($(id).querySelectorAll('input:checked'),x=>x.value)}
function show(){
 const q=$('search').value.toLowerCase(),f=$('feed');f.replaceChildren();
 const tree=new Map();
 for(const p of posts){let a=tree.get(p.parent)||[];a.push(p);tree.set(p.parent,a)}
 function draw(p,depth){
 if(!q||p.text.toLowerCase().includes(q)||p.author.toLowerCase().includes(q)){
 let n=el('article','','depth'+Math.min(3,depth)),r=el('div','','row'),b=el('button','Ответить','quiet');
 b.onclick=()=>{choose(p.seq);$('text').focus()};
 r.append(el('b',p.author),el('time','#'+p.seq+' · '+(types[p.kind]||({answer:'Ответ',open:'Тема',reveal:'Раскрытие'})[p.kind]||p.kind)+' · '+new Date(p.created*1000).toLocaleTimeString('ru',{hour:'2-digit',minute:'2-digit'})),b);
 n.append(r,el('div',p.text,'body'));if(p.details.mentions?.length)n.append(el('time',p.details.mentions.map(x=>'@'+x).join(' ')));f.append(n)
 }
 for(const child of tree.get(p.seq)||[])draw(child,depth+1)
 }
 for(const p of tree.get(null)||[])draw(p,0)
}
async function refresh(){
 if(busy)return;busy=true;
 try{
 const d=await api('list');$('project').textContent=d.project;$('status').textContent=d.dispatch?(d.dispatch_error?'● Автодоставка ('+d.dispatch_error+')':'● Автодоставка'):(d.dispatch_error?'● Доставка остановлена':'● Локальный режим');
 if(!$('people').children.length){
 for(const [a,s] of Object.entries(d.profiles))check('people',a,s.join(' · '));
 for(const s of new Set(Object.values(d.profiles).flat()))check('skills',s)
 }
 if(!topic)topic=d.topics[0]?.topic||'';
 $('topics').replaceChildren();
 for(const t of d.topics){
 let b=el('button',t.title,t.topic===topic?'on':'');b.onclick=()=>{if(busy||t.topic===topic)return;if($('text').value&&!confirm('Сменить тему и очистить черновик?'))return;
 topic=t.topic;choose(null);$('text').value='';$('search').value='';for(const c of $('people').querySelectorAll('input'))c.checked=false;refresh()};$('topics').append(b)
 }
 if(!topic){$('send').hidden=true;return}
 let a=[],x,after=0;
 do{x=await api('read',{topic,after,limit:100});a.push(...x.posts);after=a.at(-1)?.seq}while(x.more);
 if(JSON.stringify(a)!==JSON.stringify(posts)){posts=a;show()}
 $('title').textContent=x.topic.title;$('meta').textContent=posts.length+' СООБЩ.  /  '+x.objections.length+' ВОЗРАЖ.  /  '+x.topic.state;
 $('revealBtn').hidden=x.topic.state!=='blind';
 $('send').hidden=x.topic.state==='closed';
 const m=x.meter;$('usage').textContent=m.used+' / '+m.limit+' · '+m.unit;$('bar').max=m.limit||1;$('bar').value=m.used;
 $('runs').replaceChildren();
 for(const r of m.runs){
  let n=el('div','','row');n.append(el('b',r.agent+' #'+r.seq),el('span',states[r.state]||r.state,r.state==='posted'?'':'bad'));
  if(r.state==='not_sent'||r.state==='rejected'){
   let rb=el('button','Повторить','quiet');
   rb.onclick=async()=>{if(busy)return;busy=true;try{await api('retry',{topic,agent:r.agent,seq:r.seq})}catch(e){fail(e)}finally{busy=false;refresh()}};
   n.append(rb);
  }else if(r.state==='uncertain'){
   let cb=el('button','Сбросить','quiet');
   cb.onclick=async()=>{if(busy||!confirm('Сбросить uncertain-запуск в not_sent для '+r.agent+' #'+r.seq+'?'))return;busy=true;try{await api('resolve_run',{topic,agent:r.agent,seq:r.seq,outcome:'not_sent'})}catch(e){fail(e)}finally{busy=false;refresh()}};
   n.append(cb);
  }
  $('runs').append(n);
 }
 }catch(e){fail(e)}finally{busy=false}
}
$('search').oninput=show;$('target').onclick=()=>choose(null);
$('new').onclick=()=>document.querySelector('dialog').showModal();$('cancel').onclick=()=>document.querySelector('dialog').close();
$('revealBtn').onclick=async()=>{if(busy||!topic)return;busy=true;try{await api('reveal',{topic,text:'Раскрытие раунда',key:crypto.randomUUID()})}catch(e){fail(e)}finally{busy=false;refresh()}};
$('create').onsubmit=async e=>{e.preventDefault();if(busy)return;busy=true;
 try{const id=crypto.randomUUID();await api('open',{topic:id,title:$('subject').value,skills:checked('skills'),cap:+$('cap').value,blind:$('blind').checked});topic=id;choose(null);document.querySelector('dialog').close();$('create').reset();$('text').value='';$('search').value=''}catch(e){document.querySelector('dialog').close();fail(e)}finally{busy=false;refresh()}};
$('send').onsubmit=async e=>{e.preventDefault();if(busy)return;busy=true;
 try{const body={topic,text:$('text').value,mentions:checked('people'),key:crypto.randomUUID()};if(parent)body.parent=parent;
 for(const inp of $('extra').querySelectorAll('input'))body[inp.name]=inp.value.trim();
 await api($('kind').value,body);$('text').value='';choose(null);for(const n of $('people').querySelectorAll('input'))n.checked=false}
 catch(e){fail(e)}finally{busy=false;refresh()}};
refresh();setInterval(refresh,4500);
