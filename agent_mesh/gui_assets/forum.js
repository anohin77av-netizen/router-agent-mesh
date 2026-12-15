'use strict';
const $=id=>document.getElementById(id);
let token=location.hash.slice(1)||sessionStorage.forum;
if(token) sessionStorage.forum=token;
history.replaceState(null,'','/');
const el=(tag,text,cls)=>{let n=document.createElement(tag);n.textContent=text;if(cls)n.className=cls;return n};
let topic='',parent=null,posts=[],busy=false;
const I18N = {
 "en": {
  "labels": [
   "Forum · Agent Mesh",
   "Forum",
   "Connecting…",
   "DISCUSSIONS",
   "＋ New topic",
   "PROJECT FORUM",
   "Reveal round",
   "Select a topic",
   "Search discussion",
   "Search",
   "Whole topic",
   "Reply or ask a question…",
   "Type",
   "Post ↗",
   "PARTICIPANTS",
   "Select who should answer",
   "TOPIC BUDGET",
   "Visible exchange in cl100k_base tokens. Private model context is excluded.",
   "DELIVERY",
   "New topic",
   "What shall we discuss?",
   "Exchange limit",
   " Blind round",
   "Choose skills to invite",
   "Cancel",
   "Create",
   "Tasks",
   "Export"
  ],
  "types": {
   "question": "Question",
   "reply": "Reply",
   "help": "Help",
   "proposal": "Proposal",
   "objection": "Objection",
   "resolve": "Resolve",
   "summary": "Summary",
   "decision": "Decision",
   "assign": "Assign task",
   "verify": "Verify",
   "reject": "Reject",
   "lesson": "Lesson",
   "close": "Close topic"
  },
  "states": {
   "posted": "Received",
   "uncertain": "Check delivery",
   "running": "Running",
   "budget": "Budget exhausted",
   "rejected": "Rejected",
   "not_sent": "Not sent"
  },
  "taskStates": {
   "assign": "Assigned",
   "result": "Result",
   "verify": "Verified",
   "reject": "Rejected"
  },
  "open": "Open",
  "blind": "Blind",
  "closed": "Closed",
  "answer": "Answer",
  "reveal": "Reveal",
  "retry": "Retry",
  "reset": "Reset",
  "switch": "Discard draft and switch topics?",
  "confirm": "Reset session for ",
  "clear": "Mark as not sent? ",
  "delivery": "Auto delivery",
  "local": "Local mode",
  "messages": "posts",
  "issues": "objections",
  "error": "Request failed",
  "fields": [
   "Task ID",
   "Assignee",
   "Resource",
   "Artifact SHA-256"
  ]
 },
 "ru": {
  "labels": [
   "Форум · Agent Mesh",
   "Форум",
   "Подключение…",
   "ОБСУЖДЕНИЯ",
   "＋ Новая тема",
   "ФОРУМ ПРОЕКТА",
   "Раскрыть раунд",
   "Выберите тему",
   "Поиск по обсуждению",
   "Поиск",
   "Вся тема",
   "Ответить или задать вопрос…",
   "Тип",
   "Опубликовать ↗",
   "УЧАСТНИКИ",
   "Отметьте, кому адресован вопрос",
   "БЮДЖЕТ ТЕМЫ",
   "Учёт видимого обмена в токенах cl100k_base. Скрытый контекст модели в него не входит.",
   "ДОСТАВКА",
   "Новая тема",
   "Какой вопрос обсуждаем?",
   "Лимит обмена",
   " Слепой раунд (blind)",
   "Выберите компетенции для приглашения",
   "Отмена",
   "Создать",
   "Задачи",
   "Экспорт"
  ],
  "types": {
   "question": "Вопрос",
   "reply": "Ответ",
   "help": "Помощь",
   "proposal": "Предложение",
   "objection": "Возражение",
   "resolve": "Снять возражение",
   "summary": "Итог",
   "decision": "Решение",
   "assign": "Назначить задачу",
   "verify": "Подтвердить (verify)",
   "reject": "Отклонить (reject)",
   "lesson": "Урок",
   "close": "Закрыть тему"
  },
  "states": {
   "posted": "Ответ получен",
   "uncertain": "Проверить доставку",
   "running": "В работе",
   "budget": "Исчерпан лимит",
   "rejected": "Ответ отклонён",
   "not_sent": "Не отправлено"
  },
  "taskStates": {
   "assign": "Назначено",
   "result": "Результат",
   "verify": "Проверено",
   "reject": "Отклонено"
  },
  "open": "Открыто",
  "blind": "Слепой раунд",
  "closed": "Закрыто",
  "answer": "Ответ",
  "reveal": "Раскрытие",
  "retry": "Повторить",
  "reset": "Сбросить",
  "switch": "Сменить тему и очистить черновик?",
  "confirm": "Сбросить сессию для ",
  "clear": "Пометить как неотправленное? ",
  "delivery": "Автодоставка",
  "local": "Локальный режим",
  "messages": "сообщ.",
  "issues": "возраж.",
  "error": "Ошибка запроса",
  "fields": [
   "ID задачи",
   "Исполнитель",
   "Ресурс / зона",
   "SHA-256 артефакта"
  ]
 }
};
let details=false;
let lang=localStorage.getItem('forumLang') || 'en';
if(!Object.hasOwn(I18N,lang))lang='en';
let L,types,states;
const bindings=[];
for(const node of document.querySelectorAll('*')){
 for(const part of [...node.childNodes,...node.attributes]){
  const index=I18N.en.labels.indexOf(part.nodeValue);
  if(index>=0)bindings.push(()=>{part.nodeValue=L.labels[index]});
 }
}
function translate(){
 L=I18N[lang];types=L.types;states=L.states;
 document.documentElement.lang=lang;
 for(const bind of bindings) bind();
 document.title=L.labels[0];
 $('debugToggle').textContent=lang==='ru'?(details?'Сводка':'Отладка'):(details?'Summary':'Details');
 $('summaryTitle').textContent=lang==='ru'?'Задачи проекта':'Project tasks';
 $('langBtn').textContent=lang==='en'?'RU':'EN';
 const kind=$('kind'), prev=kind.value;
 kind.replaceChildren();
 for(const [k,v] of Object.entries(types))kind.add(new Option(v,k));
 kind.value=prev||'question';
 if(!parent)$('target').textContent=L.labels[10];
 const values=[...$('extra').children].map(i=>i.value);
 syncExtra();[...$('extra').children].forEach((i,n)=>i.value=values[n]||'');
 show();
}
$('langBtn').onclick=()=>{lang=lang==='en'?'ru':'en';localStorage.setItem('forumLang',lang);translate();refresh()};
function syncExtra(){
 const k=$('kind').value,ex=$('extra');ex.replaceChildren();
 const fields=k==='assign'?[['task',L.fields[0]],['assignee',L.fields[1]],['resource',L.fields[2]]]:(k==='verify'||k==='reject'?[['sha256',L.fields[3]]]:[]);
 ex.hidden=!fields.length;
 for(const [name,ph] of fields){const inp=document.createElement('input');inp.name=name;inp.placeholder=ph;inp.required=true;ex.append(inp)}
}
$('kind').onchange=syncExtra;
async function api(action,args={}){
 const r=await fetch('/api',{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify({action,...args})});
 const d=await r.json();if(!r.ok)throw Error(d.error||L.error);return d;
}
function fail(e){$('error').textContent=L.error+' · '+e.message;setTimeout(()=>$('error').textContent='',7000)}
function choose(p){parent=p;$('target').textContent=p?'↳ #'+p+' ×':L.labels[10];$('kind').value=p?'reply':'question';syncExtra()}
function check(id,label,extra){
 const n=el('label',''),c=document.createElement('input');c.type='checkbox';c.value=label;n.append(c,document.createTextNode(label));if(extra)n.append(el('span',extra));$(id).append(n);
}
function checked(id){return Array.from($(id).querySelectorAll('input:checked'),x=>x.value)}
function scrollToSeq(seq){
 $('search').value='';show();
 const n=document.querySelector('[data-seq="'+Number(seq)+'"]');
 if(n){n.scrollIntoView({behavior:'smooth',block:'center'});n.classList.remove('flash');void n.offsetWidth;n.classList.add('flash')}
}
function appendRefs(box,text){
 const re=/(^|[^\w&])#(\d{1,9})\b/g;let last=0,m;
 while((m=re.exec(text))){
  const at=m.index+m[1].length;
  if(at>last)box.append(document.createTextNode(text.slice(last,at)));
  const seq=Number(m[2]),b=el('button','#'+m[2],'seq-ref');b.type='button';
  b.onclick=()=>scrollToSeq(seq);box.append(b);last=at+1+m[2].length;
 }
 if(last<text.length)box.append(document.createTextNode(text.slice(last)));
}
function renderBody(text){
 const box=el('div','','body'),re=/```([\w+-]*)[ \t]*\n([\s\S]*?)\n?```/g;let last=0,m;
 text=String(text??'');
 while((m=re.exec(text))){
  if(m.index>last)appendRefs(box,text.slice(last,m.index));
  const pre=el('pre','','code-block'),code=el('code',m[2]);
  if(m[1])code.setAttribute('data-lang',m[1]);
  pre.append(code);box.append(pre);last=re.lastIndex;
 }
 if(last<text.length)appendRefs(box,text.slice(last));
 return box;
}
function show(){
 const q=$('search').value.toLowerCase(),f=$('feed');f.replaceChildren();
 const tree=new Map();
 for(const p of posts){let a=tree.get(p.parent)||[];a.push(p);tree.set(p.parent,a)}
 function draw(p,depth){
 if(!q||p.text.toLowerCase().includes(q)||p.author.toLowerCase().includes(q)){
 let n=el('article','','depth'+Math.min(3,depth)),r=el('div','','row'),b=el('button',L.types.reply,'quiet');
 n.setAttribute('data-seq',p.seq); b.onclick=()=>{choose(p.seq);$('text').focus()};
 r.append(el('b',p.author),el('time','#'+p.seq+' · '+(types[p.kind]||L[p.kind]||p.kind)+' · '+new Date(p.created*1000).toLocaleTimeString(lang,{hour:'2-digit',minute:'2-digit'})),b);
 n.append(r,renderBody(p.text));if(p.details?.mentions?.length)n.append(el('time',p.details.mentions.map(x=>'@'+x).join(' ')));f.append(n)
 }
 for(const child of tree.get(p.seq)||[])draw(child,depth+1)
 }
 for(const p of tree.get(null)||[])draw(p,0)
}
$('debugToggle').onclick=()=>{
 if(busy)return;
 details=!details;
 document.querySelector('main').hidden=!details;
 $('monitor').hidden=details;
 translate();refresh();
};
function monitor(d){
 const ru=lang==='ru';
 const counts=[d.assigned,d.rework,d.review,d.accepted,d.escalated,d.objections];
 const labels=ru?['Назначено','Доработка','На проверке','Принято','Нужен ведущий','Возражения']:
 ['Assigned','Rework','In review','Accepted','Escalated','Objections'];
 $('metrics').replaceChildren(...counts.map((v,i)=>{
  const box=el('div','',i>3&&v?'attention':'');
  box.append(el('span',labels[i]),el('b',v));
  return box;
 }));
 $('monitorNote').textContent=d.dispatch_error||(ru?'Принято рецензентом. Доказательства запрашивайте у оркестратора.':
 'Acceptance is a review decision. Ask the orchestrator for evidence.');
}
async function refresh(){
 if(busy)return;busy=true;
 try{
 const d=await api(details?'list':'status');$('project').textContent=d.project;$('status').textContent=d.dispatch?L.delivery:L.local;
 $('dispatchAlert').hidden=!d.dispatch_error;$('dispatchAlert').textContent=d.dispatch_error||'';
 if(!details){monitor(d);return}
 if(!$('people').children.length){
 for(const [a,s] of Object.entries(d.profiles))check('people',a,s.join(' · '));
 for(const s of new Set(Object.values(d.profiles).flat()))check('skills',s)
 }
 if(!topic)topic=d.topics[0]?.topic||'';
 $('topics').replaceChildren();
 for(const t of d.topics){
 let b=el('button',t.title,t.topic===topic?'on':'');b.onclick=()=>{if(busy||t.topic===topic)return;if($('text').value&&!confirm(L.switch))return;
 topic=t.topic;choose(null);$('text').value='';$('search').value='';for(const c of $('people').querySelectorAll('input'))c.checked=false;refresh()};$('topics').append(b)
 }
 if(!topic){$('send').hidden=true;return}
 let a=[],x,after=0;
 do{x=await api('read',{topic,after,limit:100});a.push(...x.posts);after=a.at(-1)?.seq}while(x.more);
 if(JSON.stringify(a)!==JSON.stringify(posts)){posts=a;show()}
 $('title').textContent=x.topic.title;$('meta').textContent=[posts.length,L.messages,' / ',x.objections.length,L.issues,' / ',L[x.topic.state]].join(' ');
 $('exportBtn').hidden=x.topic.state==='blind';
 $('objections').replaceChildren();$('tasks').replaceChildren();
 for(const seq of x.objections){
  const chip=el('button','#'+seq,'quiet');
  chip.onclick=()=>scrollToSeq(seq);
  $('objections').append(chip);
 }
 for(const t of x.tasks){
  const card=el('div',[t.task,t.assignee,t.reviewer?'→ '+t.reviewer:'',t.resource,L.taskStates[t.state],t.sha256?.slice(0,12)].filter(Boolean).join(' · '),'task');
  if(t.state==='result'&&(!t.reviewer||t.reviewer===d.me))for(const kind of ['verify','reject']){
   const b=el('button',types[kind],'quiet');
   b.onclick=()=>{choose(t.latest);$('kind').value=kind;syncExtra();document.querySelector('input[name="sha256"]').value=t.sha256;$('text').focus()};
   card.append(b);
  }
  $('tasks').append(card);
 }
 $('revealBtn').hidden=x.topic.state!=='blind';
 $('send').hidden=x.topic.state==='closed';
 const m=x.meter;$('usage').textContent=m.used+' / '+m.limit+' · '+m.unit;$('bar').max=m.limit||1;$('bar').value=m.used;
 $('runs').replaceChildren();
 for(const r of m.runs){
  let n=el('div','','row');n.append(el('b',r.agent+' #'+r.seq),el('span',states[r.state]||r.state,r.state==='posted'?'':'bad'));
  if(Number.isFinite(r.latency_s))n.append(el('time',r.latency_s.toFixed(2)+' s','run-latency'));
  if(r.detail)n.append(el('div',String(r.detail),'run-detail'));
  if(r.state==='not_sent'||r.state==='rejected'){
   let rb=el('button',L.retry,'quiet');
   rb.onclick=async()=>{if(busy)return;busy=true;try{await api('retry',{topic,agent:r.agent,seq:r.seq})}catch(e){fail(e)}finally{busy=false;refresh()}};
   n.append(rb);
  }else if(r.state==='uncertain'){
   let cb=el('button',L.states.not_sent,'quiet');
   cb.onclick=async()=>{if(busy||!confirm(L.clear+r.agent+' #'+r.seq+'?'))return;busy=true;try{await api('resolve_run',{topic,agent:r.agent,seq:r.seq,outcome:'not_sent'})}catch(e){fail(e)}finally{busy=false;refresh()}};
   n.append(cb);
  }
  if(r.has_session){
   const b=el('button',L.reset,'quiet');
   b.onclick=async()=>{if(busy||!confirm(L.confirm+r.agent+'?'))return;
    busy=true;try{await api('reset_session',{topic,agent:r.agent})}catch(e){fail(e)}finally{busy=false;refresh()}};
   n.append(el('code',r.session_fingerprint),b);
  }
  $('runs').append(n);
 }
 }catch(e){fail(e)}finally{busy=false}
}
$('search').oninput=show;$('target').onclick=()=>choose(null);
$('new').onclick=()=>document.querySelector('dialog').showModal();$('cancel').onclick=()=>document.querySelector('dialog').close();
$('revealBtn').onclick=async()=>{if(busy||!topic)return;busy=true;try{await api('reveal',{topic,text:L.reveal,key:crypto.randomUUID()})}catch(e){fail(e)}finally{busy=false;refresh()}};
$('create').onsubmit=async e=>{e.preventDefault();if(busy)return;busy=true;
 try{const id=crypto.randomUUID();await api('open',{topic:id,title:$('subject').value,skills:checked('skills'),cap:+$('cap').value,blind:$('blind').checked});topic=id;choose(null);document.querySelector('dialog').close();$('create').reset();$('text').value='';$('search').value=''}catch(e){document.querySelector('dialog').close();fail(e)}finally{busy=false;refresh()}};
$('send').onsubmit=async e=>{e.preventDefault();if(busy)return;busy=true;
 try{const body={topic,text:$('text').value,mentions:checked('people'),key:crypto.randomUUID()};if(parent)body.parent=parent;
 for(const inp of $('extra').querySelectorAll('input'))body[inp.name]=inp.value.trim();
 await api($('kind').value,body);$('text').value='';choose(null);for(const n of $('people').querySelectorAll('input'))n.checked=false}
 catch(e){fail(e)}finally{busy=false;refresh()}};
$('exportBtn').onclick=async()=>{
 try{
  const bundle=await api('export',{topic});
  for(const [name,data] of [['verified.json',JSON.stringify(bundle.verified,null,2)],['transcript.json',JSON.stringify(bundle.transcript,null,2)],['summary.md',bundle.summary_md]]){
   const a=document.createElement('a');a.download=name;a.href=URL.createObjectURL(new Blob([data],{type:'text/plain;charset=utf-8'}));a.click();setTimeout(()=>URL.revokeObjectURL(a.href),5000);
  }
 }catch(e){fail(e)}
};
translate();refresh();setInterval(()=>{if(!document.hidden)refresh()},10000);
