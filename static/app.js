'use strict';
const $=id=>document.getElementById(id), all=sel=>[...document.querySelectorAll(sel)];
let state,csrf='',range=0,choice='',selected='',busy=false,tab='overview',timer;
let ipRows=new Map(),detailRow,limitRule;
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const clock=(ts,date=true)=>{if(!ts)return '—';const s=new Date((ts+28800)*1000).toISOString();return (date?s.slice(5,10)+' ':'')+s.slice(11,19)};
function size(n){let u=0;while(n>=1024&&u<5){n/=1024;u++}return `${n.toFixed(u===0||n>=100?0:n>=10?1:2)} ${['B','KB','MB','GB','TB','PB'][u]}`}
const metric=n=>size(n).replace(' ',' <span>')+'</span>';
const badge=(label,on)=>`<span class="badge ${on?'':'off'}">${esc(label)}</span>`;
const ipLink=ip=>`<button class="ip" data-ip="${esc(ip)}">${esc(ip)}</button>`;
function table(head,rows,empty='暂无记录'){
 if(!rows.length)return `<div class="empty">${esc(empty)}</div>`;
 return `<div class="scroll"><table><thead><tr>${head.map(x=>`<th>${esc(x)}</th>`).join('')}</tr></thead><tbody>${rows.map(r=>'<tr>'+r.map(v=>`<td>${v}</td>`).join('')+'</tr>').join('')}</tbody></table></div>`;
}
function display(html,id){const node=$(id);if(node._html!==html){let x=node.firstElementChild?.scrollLeft||0;node.innerHTML=html;node._html=html;if(node.firstElementChild)node.firstElementChild.scrollLeft=x}}
function toast(msg,duration=4200){clearTimeout(timer);$('toast').textContent=msg;$('toast').hidden=false;timer=setTimeout(()=>$('toast').hidden=true,duration)}
function signedOut(){clearTimeout(timer);$('toast').hidden=true;csrf='';state=null;selected='';$('login').hidden=false;$('main').hidden=true;all('dialog[open]').forEach(d=>d.close())}
class PanelError extends Error {
 constructor(message,status){super(message);this.status=status}
}
const errorText=e=>e instanceof PanelError?e.message:'页面无法处理返回的数据，请刷新页面后再试。';
const operations={login:'登录',logout:'退出登录',status:'读取面板状态',ips:'读取来源 IP 列表',
 search:'查询访问记录',audit:'读取操作记录',client:'下载 clash.yaml'};
const httpReasons={400:'请求格式有误，请检查输入',401:'登录已失效，请重新登录',403:'请求被拒绝，请刷新页面并确认权限',
 404:'找不到接口，请检查面板地址，并确认页面和服务器使用的是同一版本',405:'接口不支持该请求，请核对前后端版本',408:'请求超时，请检查网络',
 409:'当前状态不允许此操作，请先核对服务状态',413:'提交的数据过大，请减少内容',429:'请求过于频繁，请稍后再试',
 500:'服务器内部错误，请查看面板运行日志',502:'网关未收到有效响应，请检查面板服务',503:'服务暂不可用，请检查面板运行状态',
 504:'网关等待超时，请检查面板服务和网络'};
function validResult(key,d){
 if(!d||typeof d!=='object'||Array.isArray(d))return false;
 const arrays=(...keys)=>keys.every(k=>Array.isArray(d[k]));
 switch(key){
  case 'login':return typeof d.csrf==='string'&&!!d.csrf;
  case 'status':return typeof d.csrf==='string'&&!!d.csrf&&!!d.info&&typeof d.today==='string'&&arrays('days','rates');
  case 'ip':return !!d.ip&&arrays('live','days','hosts','visits');
  case 'ips':case 'audit':case 'search':return arrays('rows')&&d.page>0&&d.size>0&&Number.isInteger(d.total);
  case 'action':return typeof d.message==='string'&&!!d.message.trim();
  case 'ip-limit':return 'policy' in d;
  case 'logout':return true;
  default:return false;
 }
}
async function api(path,body){
 const key=path.split('?')[0],session=csrf;
 const label=key==='ip'?`读取 ${new URLSearchParams(path.split('?')[1]).get('ip')} 的详情`:
  key==='ip-limit'?`保存 ${body.ip} 的限制`:key==='action'?actions[body.action][0]:operations[key];
 let res;
 function fail(reason,uncertain=false){
  const status=res?`（HTTP ${res.status}）`:'';
  const check=uncertain&&['action','ip-limit'].includes(key);
  const advice=check?'。请先核对操作记录（服务管理 → 操作记录），避免重复提交。':'。';
  throw new PanelError(`${label}${check?'未收到确认':'失败'}${status}。${reason.replace(/[。！]$/,'')}${advice}`,res?.status);
 }
 try{
  res=await fetch('./api/'+path,{method:body?'POST':'GET',headers:body?{'Content-Type':'application/json','X-CSRF':csrf}:{},body:body?JSON.stringify(body):undefined,signal:AbortSignal.timeout(8000)});
  if(res.status===401&&key!=='login'){
   if(session===csrf){
    signedOut();
    if(session)$('loginError').textContent='登录已失效，请重新登录。';
   }
   fail(httpReasons[401]);
  }
  const mime=res.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase();
  if(key==='client'&&res.ok){
   if(mime!=='application/yaml')fail('返回的不是 YAML 配置文件，已取消下载，请核对面板版本');
   const file=await res.blob();
   if(!file.size||!(await file.text()).trim())fail('配置文件为空，已取消下载，请检查服务器上的客户端配置');
   return file;
  }
  const text=(await res.text()).trim();
  let data;
  try{data=JSON.parse(text)}catch{/* 错误页和空响应优先按 HTTP 状态解释。 */}
  if(!res.ok){
   const reason=key==='login'&&res.status===401?'密码有误或尝试过多，请稍后再试':httpReasons[res.status];
   // 仅使用面板返回的简短中文提示，避免展示网关页面、调试堆栈和响应正文。
   const hint=res.headers.get('X-Panel-Error')==='1'&&mime==='application/json'&&typeof data?.error==='string'&&/^[^<>\r\n]{1,160}$/.test(data.error)&&/[\u4e00-\u9fff]/.test(data.error)?data.error:null;
   fail(hint||reason||'服务器拒绝了请求，请检查面板运行日志',res.status>=500||res.status===408);
  }
  if(!text)fail('服务器没有返回内容，请检查面板是否正在运行',true);
  if(text.startsWith('<'))fail('接口返回了网页，请检查面板地址和反向代理设置',true);
  if(data===undefined)fail('返回的数据不完整或格式有误，请刷新页面。如果仍然失败，请检查面板运行日志',true);
  if(!validResult(key,data))fail('响应缺少必要数据，请刷新页面并核对面板版本',true);
  return data;
 }catch(e){
  if(e instanceof PanelError)throw e;
  if(e.name==='TimeoutError'||e.name==='AbortError')fail('等待超过 8 秒，请检查网络和面板服务',true);
  fail(res?'接收数据时连接中断，请检查网络':'无法连接面板，请检查网络和面板服务',true);
 }
}
$('loginForm').onsubmit=async e=>{e.preventDefault();$('loginError').textContent='';try{csrf=(await api('login',{password:$('pass').value})).csrf;await refresh()}catch(e){$('loginError').textContent=errorText(e)}finally{$('pass').value=''}};
$('logout').onclick=async()=>{try{await api('logout',{});location.reload()}catch(e){if(state)toast(errorText(e),8000)}};
all('[data-tab]').forEach(b=>b.onclick=()=>{tab=b.dataset.tab;$('title').textContent=b.textContent;all('[data-tab]').forEach(t=>{t.classList.toggle('selected',t===b);$(t.dataset.tab).hidden=t!==b});if(state)render()});
function plot(){
 if(!state||tab!=='overview')return;
 const c=$('plot'),w=c.clientWidth,h=c.clientHeight;if(!w)return;
 const ctx=c.getContext('2d'),dpr=window.devicePixelRatio||1;c.width=w*dpr;c.height=h*dpr;ctx.scale(dpr,dpr);
 let points=state.rates,unit='/s';
 if(range){unit='';const day=Date.parse(state.today);points=Array.from({length:range},(_,i)=>{let d=new Date(day-(range-1-i)*86400000).toISOString().slice(0,10);return state.days.find(x=>x[0]===d)||[d,0,0]})}
 const value=j=>range?points.reduce((n,x)=>n+x[j],0):(points.at(-1)?.[j]||0);
 $('legend').innerHTML=`<span class="down">↓ 下载　${size(value(2))}${unit}</span><span class="up">↑ 上传　${size(value(1))}${unit}</span>`;
 const left=67,bottom=h-26,right=w-9,top=10,max=Math.max(1024,...points.flatMap(p=>p.slice(1)))*1.1;
 const X=i=>left+(right-left)*i/Math.max(1,points.length-1),Y=n=>bottom-(bottom-top)*n/max;
 ctx.font='11px Segoe UI, sans-serif';ctx.fillStyle='#667d77';ctx.strokeStyle='#e6eeea';
 for(let i=0;i<=4;i++){let n=i*max/4,y=Y(n);ctx.fillText(size(n)+unit,0,y+4);ctx.beginPath();ctx.moveTo(left,y);ctx.lineTo(right,y);ctx.stroke()}
 if(!points.length)return;
 const ticks=Math.min(w<470?3:6,points.length);
 for(let i=0;i<ticks;i++){let k=Math.round(i*(points.length-1)/Math.max(1,ticks-1));ctx.textAlign=i===0?'left':i===ticks-1?'right':'center';ctx.fillText(range?points[k][0].slice(5):clock(points[k][0],false),X(k),h-4)}
 for(const [j,col] of [[2,'#09866b'],[1,'#506fca']]){ctx.beginPath();points.forEach((p,i)=>ctx.lineTo(X(i),Y(p[j])));ctx.lineWidth=2;ctx.strokeStyle=col;ctx.stroke();let g=ctx.createLinearGradient(0,top,0,bottom);g.addColorStop(0,col+'33');g.addColorStop(1,col+'04');ctx.lineTo(X(points.length-1),bottom);ctx.lineTo(left,bottom);ctx.fillStyle=g;ctx.fill()}
}
for(const [id,n] of [['real',0],['week',7],['monthView',30]])$(id).onclick=()=>{range=n;all('.switch button').forEach(x=>x.classList.toggle('selected',x.id===id));plot()};
window.addEventListener('resize',plot);
function limitLabel(rule){
 if(!rule)return '限制';
 if(rule.blocked)return '已禁用';
 if(rule.quota && rule.used>=rule.quota*1024**3)return '已达额';
 return rule.up||rule.down?'已限速':'已设额度';
}
function paintIPs(data,{q},{total,allTotal}){
 $('total').textContent=`已记录 ${allTotal} 个来源 IP`;
 $('ipcount').textContent='· '+total;
 ipRows=new Map(data.map(row=>[row.ip,row]));
 const rows=data.map(({ip,online,today,up,down,last,rule})=>{
  const label=limitLabel(rule);
  const tools='<div class="ip-tools"><button class="ip" data-ip="'+esc(ip)+'">详情</button><button class="ip-limit '+(['已禁用','已达额'].includes(label)?'blocked':'')+'" data-limit="'+esc(ip)+'">'+label+'</button></div>';
  return [ipLink(ip),badge(online?'在线':'离线',!!online),online,size(today),size(up),size(down),clock(last),tools];
 });
 display(table(['来源 IP','状态','在线连接','今日流量','累计上传','累计下载','最后出现','操作'],rows,q?'没有匹配的 IP':'等待客户端连接，采样后将在这里显示来源 IP'),'ips');
}
let limitTarget='',limitMode='set';
function setMode(mode){
 limitMode=mode;
 for(const b of all('[data-mode]'))b.setAttribute('aria-pressed',String(b.dataset.mode===mode));
 $('limitFields').hidden=mode!=='set';
 for(const input of all('#limitFields input'))input.disabled=mode!=='set';
 $('limitCommit').textContent={set:'保存限制',block:'确认禁用 VPN',clear:'确认解除全部限制'}[mode];
 $('limitCommit').classList.toggle('danger',mode==='block');
 $('limitHint').textContent={set:'',block:'立即拦截该 IP 的 VPN 流量，直到手动解除。保留已保存的速率和额度。',clear:'取消禁用、限速和月额度。历史流量记录不变。'}[mode];
 $('limitError').textContent='';
}
function editLimit({ip,rule,used}){
 limitTarget=ip;limitRule=rule;
 $('limitIP').textContent=ip;
 $('monthUsed').textContent='本月已用 '+size(used);
 for(const [id,key] of [['rateUp','up'],['rateDown','down'],['quota','quota']])$(id).value=rule?.[key]||0;
 setMode(rule?.blocked?'block':'set');
 $('limitCommit').disabled=!!(state.preview||state.busy||!state.info.present);
 if($('limitCommit').disabled)$('limitError').textContent=state.preview?'演示模式，仅供查看':state.busy?`正在执行「${state.busy}」，请等待完成后再修改限制。`:'请先安装 VPN，再设置 IP 限制。';
 $('limitDialog').showModal();
}
$('ips').onclick=e=>{const ip=e.target.closest('[data-limit]')?.dataset.limit;if(ip)editLimit(ipRows.get(ip))};
$('detailLimit').onclick=()=>editLimit(detailRow);
for(const b of all('[data-mode]'))b.onclick=()=>setMode(b.dataset.mode);
$('limitCancel').onclick=()=>$('limitDialog').close();
$('limitDialog').onclose=()=>{$('limitForm').reset();limitTarget=''};
$('limitForm').onsubmit=async e=>{
 e.preventDefault();
 const ip=limitTarget,rule=limitRule;
 const field=(id,key)=>limitMode==='set'?Number($(id).value):limitMode==='block'?(rule?.[key]||0):0;
 const data={ip,up:field('rateUp','up'),down:field('rateDown','down'),quota:field('quota','quota'),blocked:limitMode==='block',password:$('limitPassword').value};
 if(limitMode==='set'&&!data.up&&!data.down&&!data.quota){$('limitError').textContent='请填写至少一项限制，或选择「解除全部」。';return}
 $('limitCommit').disabled=true;$('limitError').textContent='';
 try{
  const {policy}=await api('ip-limit',data);
  if(!state)return;
  if(detailRow?.ip===ip)detailRow.rule=policy;
  if(tab==='overview')sources.load(true);
  if(limitTarget===ip)$('limitDialog').close();
  toast(policy?'已更新 '+ip+' 的限制':'已解除 '+ip+' 的限制');await refresh();
 }catch(err){if(limitTarget===ip)$('limitError').textContent=errorText(err)}
 finally{$('limitCommit').disabled=false}
};
function records(id,section,endpoint,sizes,draw){
 const root=$(id+'Pager');
 root.innerHTML='<span class="count"></span><select aria-label="每页条数">'+sizes.map(n=>'<option value="'+n+'">'+n+' 条 / 页</option>').join('')+'</select><div class="pages"></div><form><input type="number" min="1" required aria-label="跳转页码" placeholder="页码"><button>跳转</button></form>';
 const count=root.querySelector('.count'),selector=root.querySelector('select'),buttons=root.querySelector('.pages'),jump=root.querySelector('input');
 let current=1,anchor,sequence=0,pending=false,filters={},delay;
 function paint(result){
  const {page,total,size}=result,pages=Math.max(1,Math.ceil(total/size));
  count.textContent='共 '+total+' 条 · '+page+' / '+pages+' 页';
  jump.max=pages;
  jump.form.hidden=buttons.hidden=pages===1;
  const button=(n,text,disabled=false)=>'<button data-page="'+n+'"'+(disabled?' disabled':'')+(n===page?' aria-current="page"':'')+'>'+text+'</button>';
  let html=button(page-1,'上一页',page===1),previous=0;
  for(const n of new Set([1,page-1,page,page+1,pages])){
   if(n<1||n>pages)continue;
   if(n>previous+1)html+='<span>…</span>';
   html+=button(n,n);previous=n;
  }
  html+=button(page+1,'下一页',page===pages);
  if(buttons._html!==html){buttons.innerHTML=html;buttons._html=html}
 }
 async function load(manual=false,page=current){
  if(!csrf||tab!==section||(!manual&&pending))return;
  clearTimeout(delay);
  const seq=++sequence;
  pending=true;
  try{
   const result=await api(endpoint,{...filters,page,size:Number(selector.value),anchor:page>1?anchor:undefined});
   if(seq!==sequence||!state||tab!==section)return;
   current=result.page;anchor=result.anchor;
   const scroller=root.nextElementSibling.querySelector('.scroll');
   const offset=manual?0:scroller?.scrollTop||0;
   paint(result);draw(result.rows,filters,result);
   const updated=root.nextElementSibling.querySelector('.scroll');
   if(updated)updated.scrollTop=offset;
   if(manual)jump.value='';
  }catch(e){
   if(seq===sequence&&state&&tab===section&&(manual||!count.textContent)){
    if(section==='history')$('filterError').textContent=errorText(e);
    else if(manual)toast(errorText(e),8000);
    else count.textContent=errorText(e);
   }
  }finally{if(seq===sequence)pending=false}
 }
 function query(values,wait=0){
  ++sequence;clearTimeout(delay);pending=true;
  filters=values;current=1;anchor=undefined;
  delay=setTimeout(()=>{pending=false;load(true,1)},wait);
 }
 buttons.onclick=e=>{const b=e.target.closest('button');if(b)load(true,Number(b.dataset.page))};
 selector.onchange=()=>query(filters);
 jump.form.onsubmit=e=>{e.preventDefault();load(true,Number(jump.value))};
 return {load,query};
}
const audits=records('audit','manage','audit',[5,10,20],rows=>{
 display(table(['时间','操作','结果'],rows.map(([t,a,r])=>[clock(t),esc(a),esc(r)]),'暂无服务操作'),'audit');
});
const visits=records('history','history','search',[50,20,100,200],(data,filters)=>{
 $('filterError').textContent='';
 const rows=data.map(([ts,user,ip,proto,host,port])=>[clock(ts),ip?ipLink(ip):'—',esc(proto.toUpperCase()),esc(host),port]);
 const empty=Object.values(filters).some(Boolean)?'没有匹配的访问记录':state.info.logging?'等待新的访问记录':'尚未开启访问记录，之前的访问无法补录';
 display(table(['时间','来源 IP','协议','目标域名或 IP','端口'],rows,empty),'visits');
});
const renderHistory=visits.load;
const sources=records('ip','overview','ips',[10,20,50],paintIPs);
$('search').oninput=()=>sources.query({q:$('search').value.trim()},250);
const form=$('filters');
function searchVisits(wait=0){
 if(!form.checkValidity())return;
 visits.query(Object.fromEntries(new FormData(form)),wait);
}
form.onsubmit=e=>{e.preventDefault();searchVisits()};
form.oninput=()=>searchVisits(350);
form.onreset=()=>{ $('filterError').textContent='';visits.query({}) };
for(const b of all('[data-period]'))b.onclick=()=>{
 const period=b.dataset.period,now=Date.now()+28800000;
 const stamp=ms=>new Date(ms).toISOString().slice(0,16);
 const date=stamp(now-(period==='yesterday'?86400000:0)).slice(0,10);
 form.elements.start.value=period==='week'?'':period==='hour'?stamp(now-3600000):date+'T00:00';
 form.elements.end.value=period==='week'?'':period==='yesterday'?date+'T23:59':stamp(now);
 searchVisits();
};
function render(){const s=state,i=s.info,locked=!!(s.busy||s.preview||!s.last);
 $('server').textContent=`${s.server}  /  TCP 443`;
 let msg=[s.preview?'演示数据 · 所有服务操作已锁定':'',s.busy?`正在执行「${s.busy}」…`:''].filter(Boolean).join('　');$('notice').textContent=msg;$('notice').hidden=!msg;
 $('status').innerHTML=badge(!s.last?'获取中':i.active?'运行中':!i.present?'未安装':i.paused?'已暂停':i.state==='failed'?'运行失败':'已停止',i.active);
 const primary=i.active?'pause':i.paused?'resume':'start';
 for(const b of [$('toggle'),$('switchVpn')]){b.textContent=actions[primary][0];b.disabled=locked||!i.present;b.onclick=()=>confirmAction(primary)}
 $('stopVpn').disabled=locked||!i.present||!!i.stopped;
 $('restartVpn').disabled=locked||!i.active;
 const sum=p=>s.days.reduce((n,[d,u,v])=>n+(d.startsWith(p)?u+v:0),0);
 $('today').innerHTML=metric(sum(s.today));$('month').innerHTML=metric(sum(s.today.slice(0,7)));$('online').textContent=s.online;$('connections').textContent=s.connections;
 $('sync').textContent=[`最近采样 ${clock(s.last)} · 北京时间`,s.error,s.journal].filter(Boolean).join(' · ');
 $('limitsError').hidden=!s.limitsError;$('limitsError').textContent=s.limitsError;
 if(tab==='overview'){sources.load();plot()}
 if(tab==='history')renderHistory();
 $('lognote').textContent=i.logging?'已开启 · 仅保存采集期间可识别的目标地址':'已关闭 · 可查看保留期内的历史记录';
 $('details').textContent=`my-vpn.service　·　内存 ${size(Number(i.memory)||0)}　·　上次启动 ${i.since||'—'}`;
 for(const b of all('.logging')){b.textContent=i.logging?'关闭记录':'开启记录';b.disabled=locked||!i.present;b.onclick=()=>confirmAction(i.logging?'log-off':'log-on')}
 $('download').disabled=locked||!i.present;$('download').onclick=()=>confirmAction('download');
 for(const b of all('[data-action]')){b.disabled=locked||(b.dataset.action==='install'?i.present:!i.present||!(i.paused||i.stopped)||i.active||i.state!=='inactive');b.onclick=()=>confirmAction(b.dataset.action)}
 if(tab==='manage')audits.load();
}
async function detail(ip){const d=await api('ip?ip='+encodeURIComponent(ip));if(ip!==selected)return;
 detailRow=d;
 const last=d.days[0],first=d.days.at(-1);$('iptitle').textContent=ip;
 display(`<p>首次观测 ${clock(first?.[4])}　·　最近观测 ${clock(last?.[5])}　·　观测连接 ${d.days.reduce((n,x)=>n+x[3],0)} 次</p><h3>当前连接</h3>`+table(['来源端口','往返延迟','连接上传','连接下载','上传速率','下载速率'],d.live.map(x=>[x.port,x.rtt?x.rtt+' ms':'—',size(x.up),size(x.down),size(x.tx)+'/s',size(x.rx)+'/s']),'目前没有活跃连接')+'<h3>每日流量</h3>'+table(['日期','上传','下载','合计','观测连接'],d.days.map(([t,u,v,n])=>[t,size(u),size(v),size(u+v),n]))+'<h3>常用目标 · 按记录次数</h3>'+table(['域名或 IP','次数','最近访问'],d.hosts.map(([h,n,t])=>[esc(h),n,clock(t)]))+'<h3>最近访问 · 最多 200 条</h3>'+table(['时间','来源端口','协议','目标地址','端口'],d.visits.map(([ts,p,proto,h,t])=>[clock(ts),p,esc(proto),esc(h),t])),'ipdata');
 if(!$('detail').open){$('detail').showModal();$('ipdata').scrollTop=0}
}
document.addEventListener('click',e=>{const ip=e.target.closest('[data-ip]')?.dataset.ip;if(ip){selected=ip;detail(ip).catch(e=>{if(selected===ip){selected='';toast(errorText(e),8000)}})}});
$('closeDetail').onclick=()=>$('detail').close();$('detail').onclose=()=>{selected=''};
$('stopVpn').onclick=()=>confirmAction('stop');
$('restartVpn').onclick=()=>confirmAction('restart');
const actions={
 start:['启动 VPN','使用现有配置启动 VPN，保留当前面板及 SSH 连接。'],
 stop:['停止 VPN','断开所有 VPN 客户端，保留密钥及管理面板。重启服务器后仍保持停止，点击启动即可恢复。'],
 restart:['重启 VPN','所有 VPN 客户端将短暂断开。管理面板保持运行。'],
 download:['下载 clash.yaml','将核对当前服务的地址、用户标识和兼容选项。文件含有连接凭据，请妥善保管。'],pause:['暂停 VPN','所有客户端将断开，配置和密钥会保留。面板重启后仍保持暂停，点击继续即可恢复。'],resume:['继续 VPN','恢复原有服务和密钥，客户端可以重新连接。'],install:['安装 VPN','将在服务器上执行 scripts/install.sh，下载并校验 Xray，生成一套新的客户端配置。'],uninstall:['卸载 VPN','将执行 scripts/uninstall.sh，删除以下服务链接和运行目录，包括密钥。旧客户端配置将失效，同时清除来源 IP 限制。面板、统计库、历史备份和项目脚本会保留。'], 'log-on':['开启访问记录','会备份服务配置并短暂重启运行中的 VPN。来源 IP、目标域名或 IP、端口和时间会进入系统日志和面板，仅在获得使用者同意后开启。'], 'log-off':['关闭访问记录','会备份配置并短暂重启运行中的 VPN。面板已有记录按保留期到期，系统日志按服务器策略保留。']};
function confirmAction(a){choice=a;const del=a==='uninstall',auth=!['start','stop','restart','pause','resume'].includes(a);$('actionTitle').textContent=actions[a][0];$('explain').textContent=actions[a][1];$('files').hidden=!del;$('files').textContent='/root/my-vpn/\n  INSTALL.json   config.json   clash.yaml\n  xray   my-vpn.service\n/etc/systemd/system/my-vpn.service\n/etc/systemd/system/multi-user.target.wants/my-vpn.service';$('confirmLabel').hidden=!del;$('phrase').required=del;$('recheck').hidden=!auth;$('again').required=auth;$('actionError').textContent='';$('commit').classList.toggle('danger',del);$('commit').textContent='确认'+actions[a][0];$('confirm').showModal()}
$('cancel').onclick=()=>$('confirm').close();$('confirm').onclose=()=>$('actionForm').reset();
$('actionForm').onsubmit=async e=>{e.preventDefault();$('commit').disabled=true;$('actionError').textContent='';try{
 if(choice==='download'){
  const file=await api('client',{password:$('again').value});
  const link=document.createElement('a');link.href=URL.createObjectURL(file);link.download='clash.yaml';link.click();
  setTimeout(()=>URL.revokeObjectURL(link.href),30000);$('confirm').close();toast('配置已校验，正在下载');return;
 }
 let r=await api('action',{action:choice,password:$('again').value,confirm:$('phrase').value});$('confirm').close();toast(r.message);await refresh()}catch(e){$('actionError').textContent=errorText(e)}finally{$('commit').disabled=false}};
async function refresh(){
 if(busy)return;
 busy=true;
 try{
  let next;
  try{next=await api('status')}
  catch(e){
   // 保留最后一次成功的快照。401 已由 api 处理，首次加载失败需给出提示。
   if(!state){$('login').hidden=false;if(e.status!==401)$('loginError').textContent=errorText(e)}
   return;
  }
  state=next;csrf=state.csrf;
  $('login').hidden=true;$('main').hidden=false;
  render();
  if(selected&&$('detail').open){
   try{await detail(selected)}catch{/* 保留详情，下一轮再读。 */}
  }
 }finally{busy=false}
}
refresh();
setInterval(()=>{if(csrf&&!document.hidden)refresh()},2000);
