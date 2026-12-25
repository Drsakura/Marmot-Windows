import {meter,setupUsage} from './usage.js'
import {validHost} from './ledger.js'
let usage=()=>{},recording=false
const $ = id => document.getElementById(id)
const invoke = (name,args) => window.__TAURI__.core.invoke(name,args)
const engine = (op,args={}) => invoke('engine',{request:{op,...args}})
const el = (tag,text,cls='') => Object.assign(document.createElement(tag),{textContent:text,className:cls})
const button = (text,onclick) => Object.assign(el('button',text),{onclick})
const blank = {nodes:[],groups:[],direct:[],mode:'strict',policy:'strict',height:190,usage:[],book:[],details:true,lan:true}
let db=structuredClone(blank),ready=false,group='',selected='',running='',secure=false
let busy=false,polling=false,detail=false,testing=false,last=null,stats={},started=0,attempt=0
let noticeTimer,saveQueue=Promise.resolve(),lines=[]
const node = id => db.nodes.find(n=>n.id===id)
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
function log(msg){
  lines.unshift([new Date().toLocaleTimeString('zh-CN',{hour12:false}),String(msg)])
  lines.length=Math.min(lines.length,300)
  output()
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
  $('clear').hidden=detail
  area.replaceChildren()
  if(!detail){
    for(const [t,msg] of lines){
      const row=el('div','')
      row.append(el('time',t),msg)
      area.append(row)
    }
    return
  }
  if(!secure){area.textContent='暂无活动链路';return}
  function add(values){const row=el('div','','detail');row.append(...values.map(v=>el('span',v)));area.append(row)}
  add(['链路','状态','最低 RTT','已发包','已收包'])
  for(const p of stats.paths||[])add([p.id,p.dead?'中断':p.active?'活跃':'空闲',p.rtt_ms+' ms',p.sent,p.received])
  if(!stats.paths?.length)area.append('核心暂未报告独立路径指标')
  if(stats.lan)area.append(el('div','局域网发现　'+stats.lan))
  area.append(el('div','本次连接　↑ '+fmt(stats.up||0)+'　↓ '+fmt(stats.down||0)))
}
function panel(){
  const n=node(running)||node(selected)
  $('current').textContent=n?.name||'未选择节点'
  $('current').title=n?.name||''
  $('info').textContent=n?'UDP · '+n.paths+' 路 · FEC '+(n.fec?'开':'关'):'请选择一个节点'
  $('power').disabled=busy||!n||!ready
  $('power').title=busy?'处理中…':running?'关闭':n?'启动':'请先选择节点'
  $('power').setAttribute('aria-checked',String(!!running))
  const status=busy?'处理中':secure?'已连接':running?'握手中':'未连接'
  if($('status').textContent!==status)$('status').textContent=status
  $('status').classList.toggle('ok',secure)
  $('foot').textContent=running?n.name+' · '+status:status
  $('address').textContent=n?.ip||'—'
  $('tun').textContent=secure?'已启用':running?'启动中':'未启动'
  $('tun').classList.toggle('ok',secure)
  $('paths').textContent=secure?(stats.paths?.length?stats.paths.filter(p=>p.active&&!p.dead).length+' / '+n.paths:n.paths===1?'1 / 1':'—'):'—'
  $('loss').textContent=secure&&Number.isFinite(stats.loss)?stats.loss.toFixed(2)+'%':'—'
  $('test').disabled=!secure||busy||testing
  $('test').textContent=testing?'测速中…':'10M 测速'
  const global=db.mode==='global'
  $('policy').value=db.policy
  $('rules').classList.toggle('active',!global)
  $('global').classList.toggle('active',global)
  $('policy').disabled=global||busy||!!running
  for(const id of ['rules','global','saveRules'])$(id).disabled=busy||!!running||!ready
  $('modeInfo').textContent=running?'关闭后可更改分流模式':global?'默认流量经过隧道':db.policy==='strict'?'已设置 '+db.direct.length+' 条直连域名，其余走隧道':'国内 IPv4 直连，自动判断域名'
  $('clearHistory').disabled=!!running||busy||!ready
  $('import').disabled=$('addGroup').disabled=!ready
}
function select(id,focus=false){
  selected=id
  for(const row of $('rows').querySelectorAll('button')){
    row.classList.toggle('selected',row.dataset.id===id)
    if(focus&&row.dataset.id===id)row.focus()
  }
  panel()
}
function draw(){
  $('groups').replaceChildren()
  for(const g of ['',...db.groups]){
    const b=button((g||'所有分组')+' '+db.nodes.filter(n=>!g||n.group===g).length,()=>{
      group=g;draw()
    })
    if(g)b.oncontextmenu=e=>menu(e,[
      ['重命名分组',()=>editGroup(g)],
      ['删除分组',()=>confirmAction('删除分组「'+g+'」？节点仍保留在所有分组。',()=>{
        db.groups=db.groups.filter(t=>t!==g)
        db.nodes.forEach(n=>{if(n.group===g)n.group=''})
        if(group===g)group=''
      })]
    ])
    b.classList.toggle('active',g===group)
    $('groups').append(b)
  }
  $('groups').querySelector('.active')?.scrollIntoView({block:'nearest',inline:'nearest'})
  const list=db.nodes.filter(n=>!group||n.group===group)
  if(!list.some(n=>n.id===selected))selected=list[0]?.id||''
  const rows=$('rows')
  rows.replaceChildren()
  for(const n of list){
    const row=button('',()=>select(n.id,true))
    row.className='row'
    row.classList.toggle('live',secure&&n.id===running)
    row.dataset.id=n.id
    const values=[n.name,n.host,n.group||'—',n.port,n.paths+' 路',rtt(n)]
    for(const v of values){const cell=el('span',v);cell.title=String(v);row.append(cell)}
    row.oncontextmenu=e=>{
      select(n.id,true)
      const entries=[['连接节点　 Enter',()=>connect(n.id)],['编辑节点',()=>edit(n)],['复制分享链接',async()=>{
        try{await navigator.clipboard.writeText(n.link);notify('已复制含密钥的链接，请妥善保管')}catch{notify('剪贴板不可用')}
      }],['删除节点',()=>remove(n)],['移至分组',null]]
      for(const g of ['',...db.groups])entries.push([(n.group===g?'✓ ':'　')+(g||'未分组'),()=>{n.group=g;save();draw()}])
      menu(e,entries)
    }
    row.ondblclick=()=>edit(n)
    row.onkeydown=e=>{
      if(e.key==='Enter'){e.preventDefault();connect(n.id)}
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
    box.append(el('span',group?'分组内还没有节点':'还没有节点'),el('small',group?'从所有分组中右键移动，或在此粘贴链接':'按 Ctrl + V 粘贴 tsubasa-x 设备链接'))
    rows.append(box)
  }
  select(selected)
  output()
}
function rtt(n){return secure&&running===n.id&&stats.rtt>0?Math.round(stats.rtt)+' ms':'—'}
function menu(e,entries){
  e.preventDefault()
  const box=$('menu')
  box.replaceChildren()
  for(const [text,action]of entries)box.append(action?button(text,()=>{box.hidden=true;action()}):el('small',text))
  box.hidden=false
  box.style.left=Math.min(e.clientX,innerWidth-box.offsetWidth-8)+'px'
  box.style.top=Math.min(e.clientY,innerHeight-box.offsetHeight-8)+'px'
}
document.addEventListener('pointerdown',e=>{if(!$('menu').contains(e.target))$('menu').hidden=true})
window.addEventListener('blur',()=>$('menu').hidden=true)
document.addEventListener('keydown',e=>{if(e.key==='Escape')$('menu').hidden=true})
function modal(title,caption,hint,action,value='',links=''){
  const d=$('modal')
  $('title').textContent=title
  $('field').hidden=!caption;$('caption').textContent=caption
  $('paste').hidden=!hint;$('hint').textContent=hint
  $('value').value=value;$('links').value=links
  $('error').textContent=''
  d.querySelector('form').onsubmit=async e=>{
    e.preventDefault()
    $('ok').disabled=true
    try{
      await action($('value').value.trim(),$('links').value.trim())
      d.close();save();draw();select(selected,true)
    }catch(err){$('error').textContent=String(err)}
    finally{$('ok').disabled=false}
  }
  d.showModal()
  $(caption?'value':hint?'links':'cancel').focus()
}
$('modal').onclose=()=>{$('links').value=''}
$('cancel').onclick=()=>$('modal').close()
function confirmAction(title,action){modal(title,'','',action)}
function editGroup(old=''){
  modal(old?'重命名分组':'新建分组','分组名称','',name=>{
    if(!name||['所有分组','未分组'].includes(name)||db.groups.some(g=>g!==old&&g===name))throw '请输入不重复的分组名'
    if(old){
      db.groups[db.groups.indexOf(old)]=name
      for(const n of db.nodes)if(n.group===old)n.group=name
    }else db.groups.push(name)
    group=name
  },old)
}
function editable(n){
  if(busy||n.id===running){notify('请先关闭当前连接');return false}
  return true
}
function remove(n){
  if(editable(n))confirmAction('删除节点「'+n.name+'」？',()=>{db.nodes=db.nodes.filter(v=>v.id!==n.id)})
}
function edit(n){
  if(!editable(n))return
  modal('编辑节点','备注','设备链接（含密钥）',async(name,text)=>{
    const parsed=await invoke('parse_links',{text})
    if(parsed.length!==1||!name)throw '请填写备注和一条设备链接'
    if(db.nodes.some(v=>v.id!==n.id&&v.link===parsed[0].link))throw '该链接已存在'
    Object.assign(n,parsed[0],{name,group:n.group})
  },n.name,n.link)
}
async function add(text){
  const parsed=await invoke('parse_links',{text})
  const before=db.nodes.length
  for(const item of parsed){
    if(db.nodes.some(n=>n.link===item.link))continue
    item.id=crypto.randomUUID()
    item.group=group
    db.nodes.push(item)
  }
  if(db.nodes.length===before)throw '这些节点已经导入'
  selected=db.nodes[before].id
  log('已导入 '+(db.nodes.length-before)+' 个节点')
}
$('import').onclick=()=>modal('导入节点','','每行一条设备分享链接，须包含 ip 或 tun',(_,text)=>add(text))
$('addGroup').onclick=()=>editGroup()
document.addEventListener('paste',async e=>{
  if(!ready||$('modal').open||$('connection').hidden||e.target.matches('input,textarea'))return
  const text=e.clipboardData.getData('text/plain').trim()
  if(!text.startsWith('tsubasa://')){notify('请复制 tsubasa:// 设备链接');return}
  e.preventDefault()
  try{await add(text);save();draw();select(selected,true)}catch(err){notify(err)}
})

function reset(){
  running='';secure=false;last=null;stats={};rates();meter.reset();usage()
  $('speed').textContent='—'
}
async function finalSample(){
  if(!running||!secure||polling)return
  try{
    const s=await engine('status')
    if(s.secure)count(s)
  }catch{}
}
async function disconnect(){
  if(busy)return
  busy=true;attempt++;panel()
  try{await finalSample();await engine('stop');log('核心已停止')}
  catch(e){log(e);notify(e)}
  finally{reset();busy=false;save();draw()}
}
async function connect(id){
  const n=node(id)
  if(!ready||busy||!n||running===id)return
  if(testing){notify('测速中，请稍后切换');return}
  busy=true;attempt++;panel()
  log((running?'切换节点，等待原核心退出':'请求 TUN 权限')+' · '+n.name)
  try{
    await finalSample()
    if(running)save()
    recording=db.details
    await engine('start',{link:n.link,mode:db.mode,direct:db.direct,lan:db.lan,details:recording})
    reset();running=id;started=Date.now()
    log('已启动核心，等待握手 · '+n.host+':'+n.port)
  }catch(e){
    try{await engine('stop')}catch{}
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
    if(!s.running)throw '核心未运行'
    stats=s
    if(secure!==s.secure){
      secure=s.secure
      if(!secure)started=Date.now()
      log(secure?'隧道已建立 · '+node(running).name:'等待重新握手')
      const hadFocus=$('rows').contains(document.activeElement)
      draw();if(hadFocus)select(selected,true)
    }
    if(!secure&&Date.now()-started>30000)throw '握手超时，请检查两端时间（偏差须在 120 秒内）、UDP 端口和设备密钥'
    if(secure){
      // A render failure must never trigger the connection error handler.
      try{count(s);usage(true)}catch{meter.status='采样异常'}
      const cell=$('rows').querySelector('.live span:last-child')
      if(cell)cell.textContent=cell.title=rtt(node(running))
    }
    panel()
    if(detail)output()
  }catch(e){
    if(generation!==attempt)return
    log(e);notify(e);await disconnect()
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
    log('10 MB 下载测试 · '+$('speed').textContent)
  }catch(e){if(generation===attempt){notify(e);log(e)}}
  finally{testing=false;panel()}
}
function setMode(mode){
  if(mode!=='global')db.policy=mode
  db.mode=mode
  save();panel()
}
$('global').onclick=()=>setMode('global')
$('rules').onclick=()=>setMode(db.policy)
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
$('clear').onclick=()=>{lines=[];output()}
for(const [i,b] of [...$('pages').children].entries())b.onclick=()=>{
  for(const [j,page]of [...document.querySelectorAll('main>section')].entries()){
    page.hidden=i!==j
    $('pages').children[j].classList.toggle('active',i===j)
  }
  $('footHint').textContent=['单击选中 · Enter 连接','仅统计本机 · 保留 32 天',''][i]
  usage();fit()
}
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
async function init(){
  try{
    const saved=await invoke('load_profiles')
    if(saved)db={...db,...saved}
    usage=setupUsage({store:()=>db,node,running:()=>running,confirm:confirmAction,save,panel,notify})
    $('direct').value=db.direct.join('\n')
    fit();ready=true
    log('已加载 '+db.nodes.length+' 个节点')
    draw()
    setInterval(tick,1000)
    setInterval(()=>{if(secure)save()},10000)
  }catch(e){
    ready=false;panel();notify(e);log('读取节点库失败，已停止写入。'+e)
  }
}
panel()
init()
