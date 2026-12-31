import {unassigned,viewName,viewFor,destination,inView,targets,checkName,importNodes,planFeed} from './groups.js'
import {diagnosticPage,activity,pathState} from './health.js'
import {setupRules} from './rules.js'
import {moreNodes,isNodeLink,isSubscription} from './protocols.js'
import {meter,setupUsage} from './usage.js'
import {validHost} from './ledger.js'
let usage=()=>{},recording=false
const $ = id => document.getElementById(id)
const invoke = (name,args) => window.__TAURI__.core.invoke(name,args)
const engine = (op,args={}) => invoke('engine',{request:{op,...args}})
const el = (tag,text,cls='') => Object.assign(document.createElement(tag),{textContent:text,className:cls})
const button = (text,onclick) => Object.assign(el('button',text),{onclick})
const health=diagnosticPage($,el), monitor=health.m
const blank = {autoUpdate:true,preset:true,autoHeal:false,nodes:[],groups:[],subscriptions:[],direct:[],rules:[],mode:'strict',policy:'strict',height:190,usage:[],book:[],details:true,lan:true,proxy:false,live:true,ai:false,hideOnClose:true}
let db=structuredClone(blank),ready=false,group='',selected='',running='',secure=false
let busy=false,polling=false,detail=false,testing=false,last=null,stats={},started=0,attempt=0
let noticeTimer,saveQueue=Promise.resolve(),lines=[]
let paused=false,frozen=[],missed=0,waitNotice=0,waiting='',hadSession=false,lastFault=''
let sessionPolicy=null
let trayChannel=null,lastTray='',quitting=false,trayAvailable=true
let helperElevated=null,lastTitle=''
const node = id => db.nodes.find(n=>n.id===id)
const subscription=g=>db.subscriptions.find(s=>s.group===g)
const feedForNode=n=>n.manual?null:subscription(n.group)
const lastUpdate=sub=>sub.time?'上次更新 '+new Date(sub.time).toLocaleString():'尚未更新'
const external=n=>!!n?.protocol&&n.protocol!=='Tsubasa'
const policyFor=n=>external(n)&&db.policy==='smart'?'strict':db.policy
const modeFor=n=>db.ai||db.mode==='global'?'global':policyFor(n)
const usesRules=n=>modeFor(n)==='strict'&&(db.preset||db.rules.some(r=>r.enabled))
const description=n=>external(n)?[n.protocol,n.transport,n.tls==='无'?'无 TLS':n.tls].join(' · '):'UDP · '+n.paths+' 路 · FEC '+(n.fec?'开':'关')
const fmt = n => {
  let i=0
  while(n>=1024 && i<4){ n/=1024; i++ }
  return n.toFixed(i?2:0)+' '+['B','KB','MB','GB','TB'][i]
}
function notify(msg){
  clearTimeout(noticeTimer)
  $('notice').textContent=String(msg)
  $('notice').hidden=false
  noticeTimer=setTimeout(()=>$('notice').hidden=true,4400)
}
function appendLog(msg,type='system',reason='',target=''){
  const row=el('div','','entry '+type)
  row.dataset.type=type
  row.append(el('time',new Date().toLocaleTimeString('zh-CN',{hour12:false})))
  if(type!=='system')row.append(el('b',type))
  const text=el('span',String(msg))
  if(reason)text.append(el('small',reason))
  row.append(text)
  if(target){
    const host=target.replace(/:\d+$/,'').replace(/^\[(.*)\]$/,'$1')
    row.title='右键测试分流规则'
    row.oncontextmenu=e=>menu(e,[
      ['测试分流规则',()=>{
        $('ruleTarget').value=host
        $('ruleTarget').dispatchEvent(new Event('input'))
        $('pages').children[2].click()
        $('ruleTest').requestSubmit()
      }],
      ['复制目标地址',()=>copy(host)]
    ])
  }
  lines.unshift(row)
  lines.length=Math.min(lines.length,800)
}
function log(msg){appendLog(msg);output()}
function events(s){
  const first=lines[0]
  for(const msg of s.coreEvents||[])appendLog('核心 · '+msg)
  for(const [type,app,proto,target,by,problem] of s.routes?.events||[]){
    const source=db.proxy&&type==='proxy'?'系统代理':app||'未知进程'
    appendLog(source+'  →  '+proto+'  '+target,type,by+(problem?' · '+problem:''),target)
  }
  if(s.routes?.skipped)appendLog('本次连接过多，已省略 '+s.routes.skipped+' 条')
  const fault=[s.flowWarning,s.dnsWarning].filter(Boolean).join(' · ')
  if(fault!==lastFault){
    appendLog(fault?'明细采样失败 · '+fault:'明细采样已恢复')
    lastFault=fault
  }
  if(s.waiting&&waiting!==s.waiting)appendLog('握手 · '+s.waiting)
  waiting=s.waiting||''
  if(lines[0]!==first&&!detail&&!paused)output()
}
function save(){
  if(!ready)return
  const profiles=structuredClone(db)
  saveQueue=saveQueue.then(()=>invoke('save_profiles',{profiles})).catch(e=>{
    notify('保存失败：'+e);log('保存失败：'+e)
  })
}
function rates(up=0,down=0){
  $('up').textContent='↑ '+fmt(up)+'/s'
  $('down').textContent='↓ '+fmt(down)+'/s'
}
function count(s){
  if(!Number.isFinite(s.up)||!Number.isFinite(s.down))return
  const now=performance.now(),dt=last?(now-last.time)/1000:0
  const {up,down}=meter.record(db,node(running),s,last)
  if(!recording)meter.status='明细已关闭'
  last={up:s.up,down:s.down,time:now}
  rates(dt?up/dt:0,dt?down/dt:0)
}
function output(){
  const area=$('output')
  $('logs').classList.toggle('active',!detail)
  $('details').classList.toggle('active',detail)
  for(const id of ['clear','pause','logFilter'])$(id).hidden=detail
  $('export').classList.toggle('push',detail)
  if(!detail){
    const filter=$('logFilter').value
    const show=(paused?frozen:lines).filter(row=>!filter||row.dataset.type===filter)
    if(show[0]!==area.firstElementChild||show.length!==area.children.length||area.dataset.filter!==filter){
      area.dataset.filter=filter
      const offset=area.scrollHeight-area.scrollTop,keep=area.scrollTop>1
      area.replaceChildren(...show)
      if(keep)area.scrollTop=area.scrollHeight-offset
    }
    return
  }
  area.replaceChildren()
  if(!secure){area.textContent='暂无活动链路';return}
  function add(values){const row=el('div','','detail');row.append(...values.map(v=>el('span',v)));area.append(row)}
  add(['链路','状态','最低 RTT','已发包','已收包'])
  for(const p of stats.paths||[])add([p.id,pathState(p),p.rtt_ms>0?p.rtt_ms+' ms':'—',p.sent,p.received])
  if(external(node(running)))area.replaceChildren(el('div',description(node(running))+' · 远端按需连接，无独立链路指标'))
  else if(!stats.paths?.length)area.append('核心暂未报告独立路径指标')
  if(stats.lan)area.append(el('div','局域网发现　'+stats.lan))
  if(Number.isFinite(stats.recovered)&&Number.isFinite(stats.delivered)){
    area.append(el('div','FEC 修复 '+stats.recovered.toLocaleString()+' 包　已交付 '+stats.delivered.toLocaleString()+' 包　·　详见网络诊断'))
  }
  area.append(el('div','本次连接　↑ '+fmt(stats.up||0)+'　↓ '+fmt(stats.down||0)))
}
function syncTray(status){
  if(!trayChannel||quitting)return
  const view={status,proxy:db.proxy,global:modeFor(node(running)||node(selected))==='global',
    ai:db.ai,ready,running:!!running,busy,selected:!!node(selected),hideOnClose:db.hideOnClose}
  const key=JSON.stringify(view)
  if(key===lastTray)return
  lastTray=key
  invoke('sync_tray',{view}).then(ok=>{
    if(lastTray!==key)return
    trayAvailable=ok!==false
    trayHint()
  }).catch(()=>{lastTray='';log('托盘状态同步失败')})
}
async function trayAction(id){
  if(quitting)return
  if(id==='quit'){
    quitting=true
    busy=true;attempt++
    try{
      if(ready&&running){await finalSample();save()}
      await saveQueue
    }finally{await invoke('finish_exit')}
    return
  }
  lastTray=''
  try{
    if(!ready||busy||document.querySelector('dialog[open]')){
      await invoke('show_main');return
    }
    if(id==='start'&&!running&&selected){
      const n=node(selected)
      if(db.proxy||testing||n?.tls==='无')await invoke('show_main')
      await connect(selected)
      if(!running)await invoke('show_main')
    }else if(id==='stop'&&running){
      await disconnect()
    }else if(!running&&!db.ai){
      if(id==='tun'||id==='proxy')inbound(id==='proxy')
      if(id==='rules'||id==='global')setMode(id==='global'?'global':policyFor(node(selected)))
    }
  }finally{panel()}
}
function trayHint(){
  $('trayCheck').checked=db.hideOnClose
  $('trayCheck').disabled=!trayChannel||!ready
  if(db.hideOnClose&&!trayAvailable){
    $('trayHint').textContent='Windows 通知区暂不可用，点击 × 将最小化到任务栏。'
    return
  }
  $('trayHint').textContent=db.hideOnClose?'点击 × 后连接继续运行。左键点击托盘图标恢复主界面，右键选择「关闭并退出」会断开连接并退出程序。':'点击 × 会断开连接并退出程序。标题栏的最小化按钮仍可将窗口收至任务栏。'
}
$('quitApp').onclick=()=>invoke('request_exit').catch(e=>notify(e))
$('trayCheck').onchange=e=>{
  db.hideOnClose=e.target.checked
  trayHint();panel();save()
}
async function bindTray(){
  try{
    const channel=new window.__TAURI__.core.Channel()
    channel.onmessage=id=>trayAction(id).catch(e=>log('托盘操作失败 · '+e))
    await invoke('register_tray',{channel})
    trayChannel=channel
    trayHint()
    panel()
  }catch{
    $('trayCheck').checked=false
    $('trayCheck').disabled=true
    $('trayHint').textContent='托盘初始化失败，请重新启动应用。'
    log('托盘初始化失败')
  }
}
function panel(){
  const n=node(running)||node(selected)
  const custom=sessionPolicy?sessionPolicy.custom:usesRules(n)
  $('current').textContent=n?.name||'未选择节点'
  $('current').title=n?.name||''
  $('info').textContent=n?description(n):'请选择一个节点'
  $('engineLabel').textContent=external(n)?'sing-box 1.14.11':db.ai||custom?'sing-box + Yamabiko':'Yamabiko 310.34'
  $('power').disabled=busy||!n||!ready
  $('power').title=busy?'处理中…':running?'关闭':n?'启动':'请先选择节点'
  $('power').setAttribute('aria-checked',String(!!running))
  const status=busy?'处理中':missed?'状态未知':stats.detached?'代理已变更':running&&monitor.alarm?monitor.alarm:secure?(external(n)?(db.proxy?'代理就绪':'TUN 就绪'):'已连接'):running?(external(n)?'启动中':hadSession?'重连中':'握手中'):'未连接'
  syncTray(status)
  const titleKey=[db.proxy,status,helperElevated].join('|')
  if(lastTitle!==titleKey){
    lastTitle=titleKey
    invoke('sync_title',{proxy:db.proxy,status,helperElevated}).catch(()=>{
      if(lastTitle===titleKey)lastTitle=''
    })
  }
  if($('status').textContent!==status)$('status').textContent=status
  $('status').classList.toggle('ok',secure&&!missed&&!stats.detached&&!monitor.alarm)
  for(const id of ['status','power'])$(id).classList.toggle('warn',!!running&&!!monitor.alarm&&!missed)
  $('autoHeal').disabled=!ready||busy||db.ai
  $('policy').options[0].textContent=db.preset?'默认配置':'自定义分流'
  $('foot').textContent=running?n.name+' · '+status:status
  $('address').textContent=db.proxy?(stats.proxyAddress||'—'):(stats.tunAddress||(external(n)||db.ai||custom?'—':n?.ip||'—'))
  $('inboundLabel').textContent=db.proxy?'系统代理':'TUN 模式'
  $('addrLabel').textContent=db.proxy?'本机端口':'网卡地址'
  $('tun').textContent=missed?'待确认':stats.detached?'已释放':secure?'已启用':running?'启动中':'未启动'
  $('tun').classList.toggle('ok',secure&&!missed&&!stats.detached)
  for(const [id,on]of [['asTun',!db.proxy],['asProxy',db.proxy]]){
    $(id).classList.toggle('active',on);$(id).setAttribute('aria-pressed',String(on))
    $(id).disabled=!!running||busy||!ready||db.ai
  }
  const native=n&&!external(n),live=native&&secure&&!missed&&!monitor.alarm
  const count=live&&activity(stats,n)
  $('pathSummary').hidden=!native
  $('paths').textContent=[live&&stats.rtt>0&&Math.round(stats.rtt)+' ms',count&&count+' 活跃'].filter(Boolean).join(' · ')||'—'
  $('repairRow').hidden=!native||n.fec===false
  $('repaired').textContent=live&&Number.isFinite(stats.recovered)?stats.recovered.toLocaleString('zh-CN')+' 包':'—'
  $('test').disabled=monitor.alarm==='链路中断'||!secure||busy||testing||!!missed||!!stats.detached
  $('test').textContent=testing?'测速中…':'10M 测速'
  const global=modeFor(n)==='global'
  $('policy').value=policyFor(n)
  $('policy').options[1].disabled=db.proxy||external(n)
  $('rules').classList.toggle('active',!global)
  $('global').classList.toggle('active',global)
  $('policy').disabled=global||busy||!!running
  for(const id of ['rules','global'])$(id).disabled=busy||!!running||!ready||db.ai
  $('saveRules').disabled=busy||!!running||!ready
  $('modeInfo').textContent=running?'关闭后可更改分流模式':global?'默认流量经过隧道':policyFor(n)==='strict'?(db.preset?'默认配置 · ':'')+'自定义 '+db.rules.filter(r=>r.enabled).length+' 条 · 白名单 '+db.direct.length+' 条':'国内 IPv4 直连，自动判断域名'
  if(db.proxy&&global)$('modeInfo').textContent='仅代理遵循系统设置的应用'
  $('clearHistory').disabled=!!running||busy||!ready
  $('restoreProxy').disabled=!!running||busy||!ready
  $('manageGroups').disabled=$('add').disabled=$('subscribe').disabled=$('addGroup').disabled=!ready||busy
  $('subscribe').textContent=subscription(group)?'更新订阅':destination(group)?'绑定订阅':'添加订阅'
  $('aiCheck').disabled=!!running||busy||!ready
  $('aiCheck').setAttribute('aria-checked',String(db.ai))
  $('aiState').textContent=running?(db.ai?(missed?'状态未知':secure?'AI 规则已加载 · 未检测实际出口':'等待 TUN 连接'):'已关闭')+' · 断开后可修改':db.ai?'已开启 · 下次连接将使用 TUN 和全局代理':'已关闭 · 沿用连接页的分流设置'
  $('aiState').classList.toggle('ok',db.ai&&secure&&!missed)
  $('modeInfo').classList.toggle('ai',db.ai)
  if(db.ai)$('modeInfo').textContent=secure&&!missed?'AI 模式 · DNS 走代理，拦截 STUN':'AI 模式 · 仅在 TUN 就绪时生效'
}
function select(id,focus=false){
  selected=id
  if(id)groupSelection.set(group,id)
  for(const row of $('rows').querySelectorAll('button')){
    row.classList.toggle('selected',row.dataset.id===id)
    if(focus&&row.dataset.id===id)row.focus()
  }
  panel()
}
const groupSelection=new Map()
function openGroup(g){
  group=g
  selected=groupSelection.get(g)||selected
  draw()
  select(selected,true)
}
function reorderGroup(g,delta){
  const i=db.groups.indexOf(g), j=i+delta
  if(i<0||j<0||j>=db.groups.length)return
  db.groups.splice(j,0,...db.groups.splice(i,1))
  save();draw()
  if($('groupManager').open)renderGroups()
}
function detach(sub){
  confirmAction('取消订阅「'+sub.group+'」并转为普通分组？节点将保留。',()=>{
    db.subscriptions=db.subscriptions.filter(s=>s!==sub)
  })
}
function deleteGroup(g){
  const count=db.nodes.filter(n=>n.group===g).length
  confirmAction('删除分组「'+g+'」？'+(subscription(g)?'同时取消订阅。':'')+(count?count+' 个节点将保留在「未分组」。':''),()=>{
    db.subscriptions=db.subscriptions.filter(s=>s.group!==g)
    db.groups=db.groups.filter(t=>t!==g)
    db.nodes.forEach(n=>{if(n.group===g)n.group=''})
    groupSelection.delete(g)
    if(group===g)group=''
  })
}
function groupActions(g,sub){
  const i=db.groups.indexOf(g)
  return [
    ...(sub?[
      ['更新订阅',()=>subscriptionDialog(sub,true)],
      ['修改订阅地址',()=>subscriptionDialog(sub)],
      ['取消订阅，保留节点',()=>detach(sub)],
      []
    ]:[['绑定订阅',()=>subscriptionDialog(null,false,'',g)],[]]),
    ['重命名分组',()=>editGroup(g)],
    ...(i>0?[['向左移动',()=>reorderGroup(g,-1)]]:[]),
    ...(i<db.groups.length-1?[['向右移动',()=>reorderGroup(g,1)]]:[]),
    ['删除分组',()=>deleteGroup(g)]
  ]
}
function viewCounts(){
  const counts=new Map([['',db.nodes.length],[unassigned,0]])
  for(const n of db.nodes){
    const name=viewFor(n.group)
    counts.set(name,(counts.get(name)||0)+1)
  }
  return counts
}
function renderGroups(){
  const q=$('filterGroups').value.trim().toLowerCase()
  const counts=viewCounts(),list=$('groupList')
  const act=fn=>()=>{$('groupManager').close();fn()}
  list.replaceChildren()
  for(const g of ['',unassigned,...db.groups]){
    if(!viewName(g).toLowerCase().includes(q))continue
    const row=el('div','','groupEntry')
    row.classList.toggle('active',g===group)
    const sub=subscription(g),index=db.groups.indexOf(g)
    const name=button(viewName(g),act(()=>openGroup(g)))
    name.title=viewName(g)
    name.append(el('small',sub?'订阅 · '+lastUpdate(sub):index>=0?'普通分组':g?'没有归入分组的节点':'全部节点'))
    row.append(name,el('span',(counts.get(g)||0)+' 个','count'))
    const ops=el('div','','groupOps')
    if(index>=0){
      for(const delta of [-1,1]){
        const b=button(delta<0?'↑':'↓',()=>reorderGroup(g,delta))
        b.disabled=!!q||index+delta<0||index+delta>=db.groups.length
        b.title=q?'清空搜索后排序':delta<0?'上移':'下移'
        b.className='order'
        ops.append(b)
      }
      if(sub){
        const update=button('更新',act(()=>subscriptionDialog(sub,true)))
        update.className='update'
        ops.append(update,button('改地址',act(()=>subscriptionDialog(sub))),button('退订',act(()=>detach(sub))))
      }else{
        const bind=button('绑定订阅',act(()=>subscriptionDialog(null,false,'',g)))
        bind.className='update';ops.append(bind)
      }
      const remove=button('删除',act(()=>deleteGroup(g)))
      remove.className='delete'
      ops.append(button('改名',act(()=>editGroup(g))),remove)
    }
    row.append(ops)
    list.append(row)
  }
  if(!list.children.length)list.append(el('div','没有找到分组','empty'))
}
$('manageGroups').onclick=()=>{
  $('filterGroups').value=''
  renderGroups()
  $('groupManager').showModal()
  $('filterGroups').focus()
}
$('closeGroups').onclick=()=>$('groupManager').close()
$('newGroup').onclick=()=>{$('groupManager').close();editGroup()}
$('newFeed').onclick=()=>{$('groupManager').close();subscriptionDialog()}
$('filterGroups').oninput=renderGroups
$('filterGroups').onkeydown=e=>{if(e.key==='Enter')$('groupList').querySelector('button')?.click()}
$('groups').onwheel=e=>{
  if(e.deltaY&&!e.ctrlKey&&$('groups').scrollWidth>$('groups').clientWidth){
    e.preventDefault();$('groups').scrollLeft+=e.deltaY
  }
}
function draw(){
  if(!$('config').hidden)refreshRules()
  $('groups').replaceChildren()
  const counts=viewCounts()
  const views=['',...(counts.get(unassigned)||group===unassigned?[unassigned]:[]),...db.groups]
  const current=node(running)
  for(const g of views){
    const b=button(viewName(g)+' '+(counts.get(g)||0),()=>openGroup(g))
    const sub=subscription(g)
    b.classList.toggle('sub',!!sub)
    b.classList.toggle('connected',!!g&&!!current&&inView(current,g))
    b.setAttribute('aria-pressed',String(g===group))
    b.title=sub?g+' · '+lastUpdate(sub)+' · 右键管理订阅':viewName(g)
    if(g&&g!==unassigned)b.oncontextmenu=e=>menu(e,groupActions(g,sub))
    b.classList.toggle('active',g===group)
    $('groups').append(b)
  }
  $('groups').querySelector('.active')?.scrollIntoView({block:'nearest',inline:'nearest'})
  const list=db.nodes.filter(n=>inView(n,group))
  if(!list.some(n=>n.id===selected))selected=list[0]?.id||''
  const rows=$('rows')
  rows.replaceChildren()
  for(const n of list){
    const row=button('',()=>select(n.id,true))
    row.className='row'
    row.classList.toggle('live',secure&&n.id===running)
    row.dataset.id=n.id
    const values=[n.name,n.protocol||'Tsubasa',n.host,n.port,n.transport||'UDP',n.tls||'—',viewFor(n.group),n.paths?n.paths+' 路':'—',rtt(n),speed(n)]
    for(const v of values){const cell=el('span',v);cell.title=String(v);row.append(cell)}
    row.firstChild.title=[n.name,description(n),n.host+':'+n.port,viewFor(n.group),feedForNode(n)?'订阅节点':'手动节点'].join(' · ')
    if(!external(n))row.children[5].title=n.obfs==='tls'?'使用 TLS 混淆前缀，不代表 TLS 会话':'Tsubasa 不使用此列'
    displayTests(n,row)
    row.oncontextmenu=e=>{
      select(n.id,true)
      const active=running===n.id,sub=feedForNode(n)
      const entries=[
        active?['断开连接',()=>disconnect()]:[running?'切换到此节点':'连接此节点',()=>connect(n.id),'Enter'],
        external(n)?['QUIC','UDP'].includes(n.transport)?[n.transport+' · 不适用 TCP 延迟',null]:['测试 TCP 延迟',()=>testDelay(n)]:['查看链路延迟',()=>notify(rtt(n)==='—'?'连接后会自动测量链路延迟':'链路 RTT · '+rtt(n))],
        ['测试下载速度',()=>active&&!$('test').disabled?$('test').click():notify('请先连接此节点，测速会下载 10 MB')],
        [],
        ['重命名',()=>rename(n),'F2'],
        ...(sub?[['更新此订阅',()=>subscriptionDialog(sub,true)]]:[['编辑节点',()=>edit(n)]]),
        ['复制服务器地址',()=>copy(n.host)],
        ['复制分享链接（含密钥）',()=>copy(n.link,true)],
        ['清除测试记录',()=>{delete n.speed;delete n.delay;save();draw()}],
        ['删除节点',()=>remove(n),'Del'],
        [sub?'复制为手动节点到':'移至分组',null]
      ]
      for(const g of targets(db))entries.push([(n.group===g?'✓ ':'　')+(g||'未分组'),()=>{
        if(n.group===g)return
        if(db.nodes.some(x=>x.group===g&&x.link===n.link))return notify('该分组已有相同节点，原节点已保留')
        if(sub)selected=importNodes(db,[n],g)[0].id
        else {n.group=g;n.manual=true}
        if(group)group=viewFor(g)
        save();draw();select(selected,true)
        notify((sub?'已复制到':'已移至')+'「'+viewFor(g)+'」')
      }])
      menu(e,entries)
    }
    row.ondblclick=()=>edit(n)
    row.onkeydown=e=>{
      if(e.key==='Enter'){e.preventDefault();connect(n.id)}
      if(e.key==='F2'){e.preventDefault();rename(n)}
      if(e.key==='Delete')remove(n)
      if(['ArrowDown','ArrowUp'].includes(e.key)){
        e.preventDefault();const next=e.key==='ArrowDown'?row.nextElementSibling:row.previousElementSibling
        if(next)select(next.dataset.id,true)
      }
    }
    rows.append(row)
  }
  if(!list.length){
    const box=el('div','','empty')
    if(subscription(group)){
      box.append(el('span','此分组暂时没有节点'),el('small','更新订阅获取节点，也可手动添加。'),button('更新订阅',()=>$('subscribe').click()))
    }else box.append(el('span',group?'分组内还没有节点':'还没有节点'),el('small',group?'从所有分组中右键移动，或在此粘贴链接':'点击左上角「＋ 添加」或按 Ctrl + V 粘贴分享链接'))
    rows.append(box)
  }
  select(selected)
  output()
}
const measuring=new Set()
const rtt=n=>measuring.has(n.id)?'测试中':n.delay?.ms?n.delay.ms+' ms':'—'
const speed=n=>n.speed?.bytes?fmt(n.speed.bytes)+'/s':'—'
function displayTests(n,row){
  if(!row)return
  for(const [index,label,value,test] of [[8,external(n)?'TCP 建连':'链路 RTT',rtt(n),n.delay],[9,'10 MB 下载',speed(n),n.speed]]){
    const cell=row.children[index]
    cell.textContent=value
    cell.title=test?label+' · '+value+' · '+new Date(test.time).toLocaleString():label+' · 暂无结果'
  }
}
async function testDelay(n){
  if(measuring.has(n.id))return
  const link=n.link
  measuring.add(n.id);draw()
  try{
    const ms=await invoke('tcp_delay',{link})
    if(node(n.id)===n&&n.link===link){n.delay={ms,time:Date.now()};save()}
  }catch(e){notify(e)}finally{measuring.delete(n.id);draw()}
}
async function copy(value,secret=false){
  try{await navigator.clipboard.writeText(value);notify(secret?'已复制含密钥的链接，请妥善保管':'已复制服务器地址')}catch{notify('剪贴板不可用')}
}
function rename(n){
  modal('重命名节点','备注','',name=>{
    if(!name)throw '请填写备注'
    n.name=name
  },n.name)
}
function hideMenu(){
  $('menu').hidden=true
  $('add').setAttribute('aria-expanded','false')
}
function menu(e,entries,anchor){
  e.preventDefault()
  const box=$('menu')
  box.replaceChildren()
  for(const [text,action,key]of entries){
    if(!text){box.append(el('hr'));continue}
    if(!action){box.append(el('small',text));continue}
    const item=button(text,()=>{hideMenu();action()})
    item.setAttribute('role','menuitem')
    if(key)item.append(el('kbd',key))
    if(text.startsWith('删除'))item.className='danger'
    box.append(item)
  }
  box.hidden=false
  box.scrollTop=0
  const rect=anchor?.getBoundingClientRect()
  box.style.left=Math.max(4,Math.min(rect?.left??e.clientX,innerWidth-box.offsetWidth-8))+'px'
  box.style.top=Math.max(4,Math.min(rect?.bottom??e.clientY,innerHeight-box.offsetHeight-8))+'px'
  if(anchor){anchor.setAttribute('aria-expanded','true');if(!e.detail)box.querySelector('button').focus()}
}
document.addEventListener('pointerdown',e=>{if(!$('menu').contains(e.target)&&!$('add').contains(e.target))hideMenu()})
window.addEventListener('blur',hideMenu)
document.addEventListener('keydown',e=>{
  if($('menu').hidden)return
  if(e.key==='Escape'||e.key==='Tab'){hideMenu();return}
  if(['ArrowDown','ArrowUp'].includes(e.key)){
    e.preventDefault()
    const items=[...$('menu').querySelectorAll('button')]
    const i=items.indexOf(document.activeElement)
    items[(i+(e.key==='ArrowDown'?1:-1)+items.length)%items.length].focus()
  }
})
function modal(title,caption,hint,action,value='',links=''){
  const d=$('modal')
  $('title').textContent=title
  $('extra').replaceChildren()
  $('saveFeed').hidden=true
  $('ok').textContent='确定'
  $('links').placeholder='tsubasa://…、hy2://…、vless://…、ss://…'
  $('field').hidden=!caption;$('caption').textContent=caption
  $('paste').hidden=!hint;$('hint').textContent=hint
  $('value').disabled=$('value').readOnly=false
  $('value').value=value;$('links').value=links
  $('error').textContent=''
  d.querySelector('form').onsubmit=async e=>{
    e.preventDefault()
    if($('ok').disabled)return
    $('saveFeed').disabled=$('ok').disabled=$('cancel').disabled=true
    $('error').textContent=''
    try{
      if(await action($('value').value.trim(),$('links').value.trim(),e.submitter===$('saveFeed'))===false)return
      d.close();save();draw();select(selected,true)
    }catch(err){$('error').textContent=String(err)}
    finally{$('saveFeed').disabled=$('ok').disabled=$('cancel').disabled=false}
  }
  d.showModal()
  $(caption?'value':hint?'links':'cancel').focus()
}
$('modal').oncancel=e=>{if($('ok').disabled)e.preventDefault()}
$('modal').onclose=()=>{$('links').oninput=null;$('links').value='';$('extra').replaceChildren();$('modal').querySelector('form').onsubmit=null}
$('cancel').onclick=()=>$('modal').close()
function confirmAction(title,action){modal(title,'','',action)}
function editGroup(old=''){
  if(!old)return subscriptionDialog(null,false,'','',true)
  modal('重命名分组','分组名称','',name=>{
    checkName(db,name,old)
    const last=groupSelection.get(old)
    groupSelection.delete(old)
    if(last)groupSelection.set(name,last)
    db.groups[db.groups.indexOf(old)]=name
    const sub=subscription(old);if(sub)sub.group=name
    for(const n of db.nodes)if(n.group===old)n.group=name
    group=name
  },old)
}
function editable(n){
  if(busy||n.id===running){notify('请先关闭当前连接');return false}
  return true
}
function remove(n){
  if(editable(n))confirmAction('删除节点「'+n.name+'」？'+(feedForNode(n)?'下次更新订阅时可能重新出现。':''),()=>{db.nodes=db.nodes.filter(v=>v.id!==n.id)})
}
function edit(n){
  if(feedForNode(n))return rename(n)
  if(!editable(n))return
  modal('编辑节点','备注','设备链接（含密钥）',async(name,text)=>{
    const parsed=await invoke('parse_links',{text})
    if(parsed.length!==1||!name)throw '请填写备注和一条设备链接'
    if(db.nodes.some(v=>v.id!==n.id&&v.group===n.group&&v.link===parsed[0].link))throw '该链接已存在'
    if(feedForNode(n))throw '请先将节点复制到其他分组，再修改链接'
    if(n.link!==parsed[0].link){delete n.delay;delete n.speed}
    Object.assign(n,parsed[0],{name,group:n.group})
  },n.name,n.link)
  if(!external(n)){
    const fec=input($('extra'),'FEC 前向纠错','',['开启','关闭'])
    fec.value=n.fec===false?'关闭':'开启'
    fec.onchange=()=>{
      try{
        const u=new URL($('links').value.trim())
        if(u.protocol!=='tsubasa:')throw Error()
        u.searchParams.set('fec',String(fec.value==='开启'))
        $('links').value=u.href
      }catch{$('error').textContent='请先填入有效的 Tsubasa 链接'}
    }
    $('links').oninput=()=>{
      try{const u=new URL($('links').value.trim());fec.value=u.searchParams.get('fec')==='false'?'关闭':'开启';fec.disabled=u.protocol!=='tsubasa:'}
      catch{fec.disabled=true}
    }
  }
}
function targetPicker(){
  const choices=targets(db).map(viewFor)
  const field=input($('extra'),'导入到','',choices)
  field.id='importGroup'
  field.value=viewFor(group)
  const hint=el('p','将作为手动节点保留，更新订阅不会删除。','groupHint')
  $('extra').append(hint)
  field.onchange=()=>hint.hidden=!subscription(field.value)
  field.onchange()
  return field
}
async function add(text,target=destination(group)){
  const parsed=await invoke('parse_links',{text})
  const added=importNodes(db,parsed,target)
  group=target|| (group?unassigned:'')
  selected=added[0].id
  const skipped=parsed.length-added.length
  log('已导入 '+added.length+' 个节点到「'+viewFor(target)+'」'+(skipped?' · 跳过 '+skipped+' 个重复节点':''))
}
async function pasteNodes(text){
  if(subscription(group)){pasteDialog(text);return}
  try{await add(text);save();draw();select(selected,true)}catch(e){notify(e)}
}
function input(parent,label,placeholder='',type='text'){
  const field=el('label',label)
  const control=Array.isArray(type)?el('select',''):Object.assign(el('input',''),{type,placeholder,autocomplete:'off',spellcheck:false})
  if(Array.isArray(type))for(const option of type)control.add(new Option(option,option))
  field.append(control);parent.append(field)
  return control
}
function subscriptionDialog(sub=null,refresh=false,url='',bind='',optional=false){
  const old=sub?.group||bind
  const active=()=>old&&node(running)?.group===old
  if(active()){notify('请先断开这个分组的节点，再更新订阅');return}
  const title=refresh?'更新订阅':sub?'修改订阅地址':old?'绑定订阅':optional?'新建分组':'添加订阅分组'
  let preview=null
  modal(title,'分组名称','',async(name,_,onlySave)=>{
    checkName(db,name,old)
    if(busy||active())throw '请先结束连接操作'
    const source=address.value.trim()
    if(optional&&!source){
      db.groups.push(name);group=name;return
    }
    let parsed
    try{parsed=new URL(source)}catch{}
    if(!source.startsWith('https://')||!parsed?.hostname||parsed.username||parsed.password||
       source.length>4096||/[\s"\\#]/.test(source))throw '请填写完整的 HTTPS 订阅地址，不含用户名、密码或片段'
    if(!preview&&!onlySave){
      $('ok').textContent='获取中…'
      $('value').disabled=address.disabled=true
      try{
        const feed=await invoke('fetch_subscription',{url:source})
        const change=planFeed(db,old,name,source,feed.nodes)
        preview=feed
        note.textContent='可用 '+change.total+' 个，新增 '+change.added+' 个，移除 '+change.removed+' 个。跳过 '+feed.skipped+' 条不支持的链接。'+
          (change.kept?'保留 '+change.kept+' 个手动节点。':'')+(change.duplicates?'与手动节点重复 '+change.duplicates+' 条。':'')
        $('saveFeed').hidden=true
        $('ok').textContent=sub?'应用更新':old?'确认绑定':'确认导入'
        return false
      }catch(e){
        $('value').disabled=false;address.disabled=refresh;sync();throw e
      }
    }
    const change=planFeed(db,old,name,source,preview?.nodes)
    Object.assign(db,change.changes)
    group=name
    if(!db.nodes.some(n=>n.group===name&&n.id===selected))selected=db.nodes.find(n=>n.group===name)?.id||''
    log(onlySave?'订阅分组已保存 · 未获取节点':'订阅已更新 · '+change.total+' 个订阅节点 · 保留 '+change.kept+' 个手动节点')
  },old)
  $('value').readOnly=!!old
  const address=input($('extra'),optional?'订阅地址（选填）':'订阅地址','https://…','password')
  address.id='feedUrl'
  address.value=sub?.url||url
  address.disabled=refresh
  const note=el('p','')
  $('extra').append(note)
  function sync(){
    const plain=optional&&!address.value.trim()
    $('saveFeed').hidden=plain||refresh
    $('ok').textContent=plain?'创建分组':'获取节点'
    note.textContent=plain?'留空创建普通分组。填写地址可创建订阅分组。':
      (old?'更新只替换订阅节点，手动节点会保留。':'支持逐行分享链接和 Base64 订阅。')+
      (refresh?'获取后预览变更，确认才会应用。':'「仅保存」不会访问订阅地址。')
  }
  address.oninput=sync
  sync()
  if(refresh)$('modal').querySelector('form').requestSubmit()
  else if(old)address.focus()
}
function manual(protocol){
  const ts=protocol==='Tsubasa',vless=protocol==='VLESS'
  modal('添加 '+protocol+' 节点','备注（可选）','',async name=>{
    const host=server.value.trim(),key=secret.value.trim(),portNumber=Number(port.value)
    if(!host||/[\s/?#@\\]/.test(host)||!key||!Number.isInteger(portNumber)||portNumber<1||portNumber>65535)throw '请填写有效地址、端口和凭据'
    const q=new URLSearchParams()
    if(ts){
      q.set('ip',ip.value.trim());q.set('paths',paths.value);q.set('obfs',obfs.value);q.set('fec',String(fec.value==='开启'))
    }else{
      q.set('type',transport.value);q.set('security',tls.value)
      if(sni.value.trim())q.set('sni',sni.value.trim())
      if(transport.value==='ws'){if(wsHost.value.trim())q.set('host',wsHost.value.trim());q.set('path',path.value.trim()||'/')}
      if(transport.value==='grpc')q.set('serviceName',service.value.trim())
      if(tls.value==='reality'){q.set('pbk',pbk.value.trim());q.set('sid',sid.value.trim());q.set('fp','chrome')}
      if(vless&&transport.value==='tcp'&&tls.value!=='none'&&flow.value!=='无')q.set('flow',flow.value)
    }
    await add(protocol.toLowerCase()+'://'+encodeURIComponent(key)+'@'+host+':'+portNumber+'?'+q+'#'+encodeURIComponent(name),destination(target.value))
  })
  const grid=el('div','','fields')
  $('extra').append(grid)
  const field=(...args)=>input(grid,...args)
  const server=field('服务器地址','example.com'),port=field('端口','1–65535','number')
  port.value=ts?'':'443'
  const secret=field(ts?'设备密钥':vless?'UUID':'密码','','password')
  let ip,paths,obfs,fec,transport,tls,sni,wsHost,path,service,pbk,sid,flow
  if(ts){
    ip=field('设备地址','10.9.0.2/24');paths=field('并发路数','','number');paths.value='1'
    obfs=field('混淆前缀','',['none','tls']);fec=field('FEC','',['开启','关闭'])
  }else{
    transport=field('传输','',['tcp','ws','grpc']);tls=field('安全','',vless?['tls','reality','none']:['tls'])
    sni=field('服务器名称（SNI）','可选')
    flow=field('流控（Flow）','',['无','xtls-rprx-vision'])
    wsHost=field('WS 主机名','可选');path=field('WS 路径','/');service=field('gRPC 服务名')
    pbk=field('Reality 公钥');sid=field('短 ID')
    const change=()=>{
      for(const [f,on]of [[sni,tls.value!=='none'],[flow,vless&&transport.value==='tcp'&&tls.value!=='none'],[wsHost,transport.value==='ws'],[path,transport.value==='ws'],[service,transport.value==='grpc'],[pbk,tls.value==='reality'],[sid,tls.value==='reality']])f.parentElement.hidden=!on
    }
    transport.onchange=tls.onchange=change;change()
    $('extra').append(el('p','由 sing-box 处理，支持 TUN 和系统代理。'))
  }
  const target=targetPicker()
}
function pasteDialog(text=''){
  modal('导入节点','','每行一条分享链接，支持 Tsubasa、HY2、VLESS、VMess、SS、Trojan 等',(_,links)=>add(links,destination(target.value)),'',text)
  const target=targetPicker()
}
$('add').onclick=e=>{
  if(!$('menu').hidden){hideMenu();return}
  $('pages').firstElementChild.click()
  menu(e,[
    ['从剪贴板导入',async()=>{
      let text=''
      try{text=(await navigator.clipboard.readText()).trim()}catch{}
      if(isSubscription(text)){subscriptionDialog(null,false,text);return}
      if(!isNodeLink(text)){pasteDialog();return}
      await pasteNodes(text)
    },'Ctrl + V'],
    ['粘贴分享链接…',pasteDialog],
    ['添加订阅分组',()=>subscriptionDialog()],
    ['新建普通分组',()=>editGroup()],
    [],['手动添加',null],
    ...['Tsubasa','VLESS','Trojan'].map(p=>[p+' 节点',()=>manual(p)]),
    ['Hysteria 2 (HY2)',()=>moreNodes({modal,el,input,add,$,targetPicker,destination},'Hysteria 2 (HY2)')],
    ['更多协议…',()=>moreNodes({modal,el,input,add,$,targetPicker,destination})]
  ],$('add'))
}
$('subscribe').onclick=()=>subscriptionDialog(subscription(group),!!subscription(group),'',destination(group))
$('addGroup').onclick=()=>editGroup()
document.addEventListener('paste',async e=>{
  if(!ready||busy||document.querySelector('dialog[open]')||$('connection').hidden||e.target.matches('input,textarea'))return
  const text=e.clipboardData.getData('text/plain').trim()
  if(isSubscription(text)){e.preventDefault();subscriptionDialog(null,false,text);return}
  if(!isNodeLink(text)){notify('请复制节点分享链接或 HTTPS 订阅地址');return}
  e.preventDefault()
  await pasteNodes(text)
})

function reset(again=false){
  if(!again){monitor.endSession(Date.now());health.render()}
  helperElevated=null
  missed=0;waitNotice=0;waiting='';hadSession=false;lastFault=''
  sessionPolicy=null;running='';secure=false;last=null;stats={};rates();meter.reset();usage()
  $('speed').textContent='—'
}
async function finalSample(){
  if(!running||!secure||polling)return
  try{
    const s=await engine('status')
    if(s.secure)count(s)
  }catch{}
}
async function disconnect(reason='手动关闭'){
  if(busy)return
  busy=true;attempt++;panel()
  try{
    if(reason==='手动关闭'&&!missed)await finalSample()
    const result=await engine('stop',{cause:reason==='手动关闭'?'manual':'failure'})
    events(result);log('核心已停止 · '+reason)
  }
  catch(e){log(e);notify(e)}
  finally{reset();busy=false;save();draw()}
}
async function connect(id,confirmed=false,again=false){
  const n=node(id)
  if(!ready||busy||quitting||!n||running===id&&!again)return
  if(testing){notify('测速中，请稍后切换');return}
  if(db.ai&&external(n)&&n.tls==='无'){notify('AI 模式需要使用 TLS 或 Reality 的节点');return}
  if(!again&&(db.ai||usesRules(n)&&!db.proxy)&&!external(n)&&!/^\d+\.\d+\.\d+\.\d+$/.test(n.host)){notify('AI 模式和自定义 TUN 分流需要 IPv4 地址的 Tsubasa 节点');return}
  if(external(n)&&n.tls==='无'&&!confirmed){
    confirmAction('此节点未启用 TLS，连接内容可能暴露。'+(db.proxy&&!running?'将启用 Windows 系统代理，断开时尝试恢复。':'')+'继续连接？',()=>connect(id,true))
    return
  }
  if(db.proxy&&!running&&!confirmed){
    confirmAction('启用系统代理？'+(external(n)?'本地端口就绪后':'握手成功后')+'会替换当前 Windows 代理，可能影响其他客户端。断开时尝试恢复原设置。',()=>connect(id,true))
    return
  }
  const request=again?sessionPolicy.request:{link:n.link,mode:modeFor(n),preset:modeFor(n)==='strict'&&db.preset,rules:usesRules(n)?structuredClone(db.rules):[],direct:db.ai?[]:[...db.direct],lan:db.lan,details:db.details,proxy:db.proxy,live:db.live,ai:db.ai}
  if(external(n)||db.ai||request.preset||request.rules.some(r=>r.enabled)){
    busy=true;panel()
    try{await invoke('check_core')}catch(e){const msg=String(e)+(request.preset?'。默认配置需要 sing-box，可在配置页改用「仅自定义」。':'');notify(msg);log(msg);return}finally{busy=false;panel()}
  }
  if(quitting)return
  busy=true;attempt++;panel()
  log(again?'链路持续中断，正在重新连接原节点':(running?'切换节点，等待原核心退出':db.proxy?'准备系统代理':'请求 TUN 权限')+' · '+n.name)
  try{
    await finalSample()
    if(quitting)return
    if(running)save()
    recording=request.details
    const startedCore=await engine('start',request)
    reset(again);running=id
    monitor.start({name:n.name,protocol:n.protocol,fec:n.fec,paths:n.paths},Date.now(),again)
    health.render()
    sessionPolicy={request,custom:request.preset||request.rules.some(r=>r.enabled),rules:request.rules,direct:request.direct,preset:request.preset}
    helperElevated=startedCore.helperElevated??null;started=Date.now()
    log('核心已启动 · '+description(n)+' · '+(db.proxy?'系统代理':'TUN')+(db.ai?' · AI 模式':'')+(external(n)?(db.proxy?' · 等待本地端口':' · 等待网卡'):' · 等待握手'))
  }catch(e){
    try{await engine('stop',{cause:'failure'})}catch(stopError){log(stopError)}
    reset();notify(e);log(e)
  }finally{busy=false;draw();select(selected,true)}
}
async function tick(){
  if(busy||polling||!running)return
  polling=true
  const generation=attempt
  try{
    const s=await engine('status')
    if(generation!==attempt)return
    events(s)
    if(!s.running){
      const why=s.stopReason||'核心未运行'
      log(why+(s.exitCode!=null?' · 退出码 '+s.exitCode:''))
      notify(why);reset();save();draw();return
    }
    if(s.warning){
      monitor.gap();health.render()
      missed=s.failures||missed+1
      if(missed<=3||missed%10===0)log(s.warning+' · '+s.statusMs+' ms · 第 '+missed+' 次 · 保留核心并重试')
      rates();panel();return
    }
    if(missed)log('控制接口已恢复 · 连续失败 '+missed+' 次')
    missed=0
    if(s.detached&&!stats.detached)log('Windows 代理已被其他程序更改，已停止接管')
    if(s.proxyAddress&&!stats.proxyAddress)log('已接管系统代理 · HTTP '+s.proxyAddress)
    if(s.gapMs>8000)log('状态采样间隔 '+Math.round(s.gapMs/1000)+' 秒 · 请检查休眠或调度延迟')
    stats=s
    const lastAlarm=monitor.alarm
    monitor.sample(s,Date.now())
    if(lastAlarm!==monitor.alarm)log(monitor.alarm||(s.secure?'链路恢复':'等待重新握手'))
    health.render()
    if(secure!==s.secure){
      secure=s.secure
      if(!secure){started=Date.now();waitNotice=0;rates()}
      else hadSession=true
      log(secure?(external(node(running))?(db.proxy?'系统代理':'TUN')+'就绪，远端按需连接 · ':'隧道已建立 · ')+node(running).name:'等待重新握手')
      const hadFocus=$('rows').contains(document.activeElement)
      draw();if(hadFocus)select(selected,true)
    }
    if(!secure&&Date.now()-started>30000&&Date.now()-waitNotice>60000){
      waitNotice=Date.now();log('已等待握手 '+Math.floor((Date.now()-started)/1000)+' 秒 · 核心继续重试，请检查时钟、端口和设备密钥')
    }
    if(secure){
      // A render failure must never trigger the connection error handler.
      try{count(s);usage(true)}catch{meter.status='采样异常'}
      const n=node(running)
      if(!external(n)&&s.rtt>0)n.delay={ms:Math.round(s.rtt),time:Date.now()}
      displayTests(n,$('rows').querySelector('.live'))
    }
    panel()
    if(detail)output()
    if(db.autoHeal&&!db.ai&&!external(node(running))&&!testing&&!s.detached&&!quitting){
      await monitor.probe(Date.now(),()=>invoke('speed_test',{probe:true}))
      if(generation===attempt&&db.autoHeal&&!busy&&!quitting&&monitor.shouldRetry(Date.now())){
        monitor.retries++;monitor.stall=null
        await connect(running,true,true)
      }
    }
  }catch(e){
    if(generation!==attempt)return
    if(String(e).includes('10060')){
      monitor.gap();health.render();missed++;rates();log('本机状态请求超时 · 10060 · 保留核心并重试');panel();return
    }
    if(e instanceof Error){log('界面更新异常 · '+e.message);return}
    log(e);notify(e)
    if(/助手连接|助手响应/.test(String(e))){
      log('控制助手断开，无法确认核心状态，请检查网络设置');reset();save();draw();return
    }
    await disconnect('助手或接入模式异常')
  }finally{polling=false}
}
$('power').onclick=()=>running?disconnect():connect(selected)
$('test').onclick=async()=>{
  const generation=attempt
  testing=true;panel()
  try{
    const v=await invoke('speed_test')
    if(generation!==attempt)return
    $('speed').textContent=fmt(v)+'/s'
    const n=node(running)
    n.speed={bytes:v,time:Date.now()}
    displayTests(n,$('rows').querySelector('.live'))
    save();log('10 MB 下载测试 · '+$('speed').textContent)
  }catch(e){if(generation===attempt){notify(e);log(e)}}
  finally{testing=false;panel()}
}
function setMode(mode){
  if(db.ai)return
  if(mode!=='global')db.policy=mode
  db.mode=mode
  save();panel()
}
$('global').onclick=()=>setMode('global')
function inbound(proxy){
  if(!ready||busy||running||db.ai)return
  db.proxy=proxy
  if(proxy&&db.policy==='smart'){
    db.policy='strict';if(db.mode!=='global')db.mode='strict'
    notify('系统代理不支持智能分流，规则模式改用白名单')
  }
  save();panel()
}
$('asTun').onclick=()=>inbound(false)
$('asProxy').onclick=()=>inbound(true)
$('liveCheck').onchange=e=>{db.live=e.target.checked;save();notify('下次连接生效')}
$('restoreProxy').onclick=()=>confirmAction('检查异常退出时留下的代理备份？仅在系统代理仍与本程序接管时一致的情况下恢复。',async()=>{
  if(running||busy)throw '请先关闭连接'
  const result=await engine('restore')
  notify(result.restored?'已恢复接管前的系统代理':'没有匹配的备份，系统设置未更改')
})
$('rules').onclick=()=>setMode(policyFor(node(selected)))
$('policy').onchange=e=>setMode(e.target.value)
$('saveRules').onclick=()=>{
  const rules=[...new Set($('direct').value.toLowerCase().split(/\s+/).filter(Boolean))]
  if(rules.length>500||rules.some(d=>!validHost(d.replace(/^=/,'')))){
    notify('最多 500 条，仅支持纯域名，例如 example.cn');return
  }
  db.direct=rules;$('direct').value=rules.join('\n');save();panel();notify('已更新直连白名单')
}
$('logs').onclick=()=>{detail=false;output()}
$('details').onclick=()=>{detail=true;output()}
$('clear').onclick=()=>{lines=[];frozen=[];output()}
$('logFilter').onchange=()=>{$('output').scrollTop=0;output()}
$('pause').onclick=()=>{
  paused=!paused;frozen=paused?lines.slice():[]
  $('pause').setAttribute('aria-pressed',String(paused));$('pause').textContent=paused?'继续':'暂停'
  output()
}
$('export').onclick=async()=>{
  try{const path=await invoke('export_diagnostics');notify('已导出诊断文件 · '+path)}
  catch(e){notify('导出失败 · '+e)}
}
$('pathSummary').onclick=()=>$('pages').children[3].click()
$('healthExport').onclick=$('export').onclick
$('autoHeal').onchange=()=>{db.autoHeal=$('autoHeal').checked;monitor.stall=null;monitor.probeAt=null;save()}
const refreshRules=setupRules({$,el,button,modal,input,confirmAction,invoke,notify,save,panel,
  store:()=>db,mode:()=>modeFor(node(running)||node(selected)),locked:()=>!ready||busy,active:()=>sessionPolicy,
  enable:()=>setMode('strict')})
for(const [i,b] of [...$('pages').children].entries())b.onclick=()=>{
  for(const [j,page]of [...document.querySelectorAll('main>section')].entries()){
    page.hidden=i!==j
    $('pages').children[j].classList.toggle('active',i===j)
  }
  $('footHint').textContent=['单击选中 · Enter 连接','仅统计本机 · 保留 32 天','本地匹配 · 不发起 DNS 查询','仅本机采样 · 最近一次连接',''][i]
  usage();fit()
  if(i===2)refreshRules()
  if(i===3)health.render()
  if(i===4)highlightSection()
}
$('aiCheck').onclick=()=>{
  if(!ready||busy||running)return
  db.ai=!db.ai
  if(db.ai){db.previousProxy=db.proxy;db.proxy=false}
  else{db.proxy=!!db.previousProxy;delete db.previousProxy}
  save();panel()
}
const scrollSettings=$('settingScroll')
const sections=[...scrollSettings.children]
const jumpButtons=sections.map(section=>{
  const b=button(section.querySelector('h3').textContent,()=>{
    scrollSettings.scrollTo({top:section.offsetTop,behavior:matchMedia('(prefers-reduced-motion: reduce)').matches?'instant':'smooth'})
  })
  $('settingNav').append(b)
  return b
})
function highlightSection(){
  if($('settings').hidden)return
  const active=sections.findLastIndex(section=>section.offsetTop<=scrollSettings.scrollTop+30)
  jumpButtons.forEach((b,i)=>{
    if(i===active)b.setAttribute('aria-current','location')
    else b.removeAttribute('aria-current')
  })
}
scrollSettings.addEventListener('scroll',highlightSection,{passive:true})
const resizeSettings=new ResizeObserver(highlightSection)
for(const section of sections)resizeSettings.observe(section)
const split=$('split')
let drag=null
function fit(){
  if($('connection').hidden)return
  const height=Math.min(Math.max(db.height,86),$('connection').clientHeight-168)
  $('connection').style.setProperty('--log-height',height+'px')
  split.setAttribute('aria-valuenow',height)
  return height
}
split.onpointerdown=e=>{
  if(e.button!==0)return
  drag=e.clientY+fit();split.setPointerCapture(e.pointerId)
}
split.onpointermove=e=>{if(drag!==null){db.height=drag-e.clientY;db.height=fit()}}
split.onlostpointercapture=()=>{drag=null;save()}
split.ondblclick=()=>{db.height=190;fit();save()}
split.onkeydown=e=>{
  if(['ArrowDown','ArrowUp'].includes(e.key)){
    e.preventDefault();db.height=fit()+(e.key==='ArrowUp'?18:-18);db.height=fit();save()
  }
}
window.addEventListener('resize',fit)
let pendingUpdate='',checkingUpdate=false
async function checkUpdate(online){
  if(checkingUpdate||quitting||!ready)return
  checkingUpdate=true
  const action=$('updateAction'),status=$('updateStatus')
  action.disabled=true
  if(online)status.textContent='正在检查，有新版时将自动下载…'
  try{
    const info=await invoke('update_info',{online})
    $('appVersion').textContent='v'+info.current
    $('aboutVersion').textContent=info.current
    pendingUpdate=info.pending||''
    $('updateReady').hidden=!pendingUpdate
    $('updateReady').title='已验证 v'+pendingUpdate+'，重启后生效'
    status.classList.toggle('ready',!!pendingUpdate)
    status.textContent=pendingUpdate?'v'+pendingUpdate+' 已下载并通过签名校验':online?'没有更新的正式版':''
    action.textContent=pendingUpdate?'重启更新':'检查更新'
    action.className=pendingUpdate?'primary':'outline'
  }catch(e){status.textContent=String(e)}
  finally{checkingUpdate=false;action.disabled=false}
}
function restartUpdate(){
  if(!pendingUpdate||quitting||busy||testing||checkingUpdate||!ready){
    notify('请等当前操作完成后再试');return
  }
  const version=pendingUpdate
  confirmAction('重启并更新到 v'+version+'？',async()=>{
    if(busy||testing||quitting||checkingUpdate||version!==pendingUpdate)throw '当前状态已变化，请重新确认'
    busy=true;attempt++;panel()
    try{
      await finalSample()
      await saveQueue
      // A failed vault write must cancel the restart, even if an earlier save was retried.
      await invoke('save_profiles',{profiles:structuredClone(db)})
      await invoke('restart_update',{version})
      return false
    }catch(e){
      busy=false;panel()
      // A deleted or invalid cache should return to "Check", not retry the same file.
      await checkUpdate(false)
      if(!pendingUpdate){$('modal').close();notify(String(e));return false}
      throw e
    }
  })
  $('extra').append(el('p',(running?'本次连接将断开，重启后请手动连接。':'')+'节点和设置会保留。安装版可能需要管理员授权。'))
  $('ok').textContent='重启更新'
  $('cancel').textContent='稍后'
  $('modal').addEventListener('close',()=>{$('cancel').textContent='取消'},{once:true})
}
function startUpdates(){
  $('autoUpdate').checked=db.autoUpdate
  $('autoUpdate').disabled=false
  const auto=()=>{if(db.autoUpdate&&!pendingUpdate)checkUpdate(true)}
  $('autoUpdate').onchange=()=>{db.autoUpdate=$('autoUpdate').checked;save();auto()}
  $('updateAction').onclick=()=>pendingUpdate?restartUpdate():checkUpdate(true)
  $('updateReady').onclick=restartUpdate
  checkUpdate(false).then(auto)
  setInterval(auto,12*60*60*1000)
}
async function init(){
  try{
    const saved=await invoke('load_profiles')
    if(saved)db={...db,...saved}
    if(saved&&saved.preset==null&&(db.rules.length||db.direct.length))db.preset=false
    $('autoHeal').checked=db.autoHeal
    if(db.ai)db.proxy=false
    $('liveCheck').checked=db.live
    usage=setupUsage({store:()=>db,node,running:()=>running,confirm:confirmAction,save,panel,notify})
    $('direct').value=db.direct.join('\n')
    fit();ready=true
    startUpdates()
    if(!$('config').hidden)refreshRules()
    log('已加载 '+db.nodes.length+' 个节点')
    draw()
    setInterval(tick,1000)
    setInterval(()=>{if(secure)save()},10000)
  }catch(e){
    ready=false;panel();notify(e);log('读取节点库失败，已停止写入。'+e)
  }
  await bindTray()
}
panel()
init()
