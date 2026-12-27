import {aggregate,bounds,move,midnight,prune,validHost,covered,Samples} from './ledger.js'

const $=id=>document.getElementById(id)
const element=(tag,cls,text='')=>Object.assign(document.createElement(tag),{className:cls,textContent:text})
const bytes=n=>{
  let i=0
  while(n>=1024&&i<5){n/=1024;i++}
  return n.toFixed(i?1:0)+' '+['B','KB','MB','GB','TB','PB'][i]
}
const pct=(n,total)=>!total?'—':n&&n/total<0.0005?'<0.1%':(100*n/total).toFixed(1)+'%'
const md=d=>(d.getMonth()+1)+'月'+d.getDate()+'日'
const hours=i=>String(i).padStart(2,'0')+':00'
export const meter=new Samples()
let span='day',kind='hosts',anchor=null,search=''
export function setupUsage({store,node,running,confirm,save,panel,notify}){
  const db=store()
  let visibleLimit=100
  prune(db,new Date())
  function navigate(n){
    visibleLimit=100
    const d=move(bounds(anchor||new Date(),span)[0],n,span)
    anchor=+d>=+bounds(new Date(),span)[0]?null:d
    render()
  }
  $('prevDate').onclick=()=>navigate(-1)
  $('nextDate').onclick=()=>navigate(1)
  $('goToday').onclick=()=>{anchor=null;visibleLimit=100;render()}
  for(const b of document.querySelectorAll('[data-span]'))b.onclick=()=>{
    span=b.dataset.span;anchor=null;visibleLimit=100;render()
  }
  for(const b of $('rankTabs').children)b.onclick=()=>{
    kind=b.dataset.kind
    search='';visibleLimit=100;$('rankSearch').value='';$('rankList').scrollTop=0;render()
  }
  $('rankSearch').oninput=e=>{search=e.target.value.trim().toLowerCase();visibleLimit=100;$('rankList').scrollTop=0;render()}
  for(const [id,key] of [['lanCheck','lan'],['recordCheck','details']]){
    $(id).checked=db[key]
    $(id).onchange=()=>{db[key]=$(id).checked;save();notify(running()?'设置已保存，下次连接生效':'设置已保存')}
  }
  $('clearHistory').onclick=()=>{
    if(running()){notify('请先关闭连接，再清空用量');return}
    confirm('清空全部用量和排行记录？此操作无法撤销。',()=>{
      if(running())throw '请先关闭连接'
      db.usage=[];db.book=[];meter.reset();render()
    })
  }
  function suggest(host){
    if(!validHost(host)||covered(db.direct,host))return
    if($('direct').value!==db.direct.join('\n')){notify('请先保存设置中的白名单修改');return}
    confirm('仅将 '+host+' 加入精确直连白名单？在「自定义分流」下重连生效，优先匹配自定义规则。',()=>{
      if(db.direct.length>=500)throw '白名单最多 500 条'
      if(!covered(db.direct,host))db.direct.push('='+host)
      $('direct').value=db.direct.join('\n')
      panel();render();notify('已加入白名单，当前连接保持不变')
    })
  }
  function chart(a,saved){
    const byHour=span==='day'&&!saved
    const series=byHour?a.hours.map((n,i)=>[hours(i),n]):
      a.days.map(d=>[md(d.date),saved?d.direct:d.total])
    const max=Math.max(...series.map(r=>r[1]))
    const title=max?'峰值  '+series.find(r=>r[1]===max)[0]+'   '+bytes(max):
      a.up+a.down&&byHour?'旧记录没有小时明细':'暂无记录'
    $('trendTitle').textContent=saved?'每日直连':byHour?'时段分布':'每日用量'
    const hint=$('barHint')
    hint.textContent=title
    const bars=$('bars')
    const parts=series.map(([label,n],i)=>{
      const tick=series.length<=8||i===series.length-1||(i% (byHour?6:5)===0&&series.length-i>2)
      const col=element('div','barColumn')
      const mark=element('i','')
      mark.style.height=n?Math.max(2,100*n/max)+'%':'0'
      col.append(mark,element('small','',tick?(byHour?i+'时':label):''))
      col.title=label+'  '+bytes(n)
      col.onmouseenter=()=>hint.textContent=col.title
      col.onmouseleave=()=>hint.textContent=title
      return col
    })
    bars.replaceChildren(...parts)
  }
  function rank(a,refresh){
    const saved=kind==='saved',isNode=kind==='nodes',candidate=kind==='suggest'
    const input=$('rankSearch')
    input.hidden=saved
    input.placeholder=kind==='apps'?'搜索应用':isNode?'搜索节点':'搜索域名或 IP'
    for(const b of $('rankTabs').children)b.classList.toggle('active',b.dataset.kind===kind)
    const base=isNode?a.up+a.down:a.proxy+a.direct
    let rows=saved?a.days.filter(d=>d.samples).map(d=>({key:md(d.date),total:d.direct})):
      [...(candidate?a.hosts:a[kind]).values()]
    if(candidate)rows=rows.filter(r=>r.cn&&validHost(r.key)&&!covered(db.direct,r.key)).map(r=>({...r,total:r.cn}))
    if(!saved)rows.sort((x,y)=>y.total-x.total||x.key.localeCompare(y.key))
    const filtered=rows.filter(r=>saved||r.key.toLowerCase().includes(search))
    const count=(search?filtered.length+' / ':'')+rows.length
    const history=saved?db.book.filter(b=>b.samples):[]
    const notes={
      hosts:count+' 个目的地 · 按已计量流量排序，无法识别域名时显示 IP',
      apps:count+' 个应用 · 依据 Windows 进程归属，未识别的单独汇总',
      nodes:count+' 个节点 · 按核心报告的隧道流量统计',
      suggest:count+' 个候选 · 代理访问的 CN 注册网段域名，仅供参考。手动添加，下次连接生效',
      saved:'所选期间 '+(a.samples?bytes(a.direct):'—')+' · 账本 '+history.length+' 天累计 '+
        (history.length?bytes(history.reduce((n,r)=>n+r.direct,0)):'—')+' · 仅按已计量直连估算'
    }
    $('rankNote').textContent=notes[kind]
    const list=$('rankList')
    const selection=window.getSelection()
    if(refresh && (list.contains(document.activeElement)||list.matches(':active')||
      list.querySelector('button:hover')||(!selection?.isCollapsed&&list.contains(selection?.anchorNode))))return
    if(!filtered.length){
      list.replaceChildren(element('div','empty',search?'没有匹配的记录':candidate?'暂无符合条件的域名':
        !db.details&&!isNode?'明细统计已关闭，可在设置中开启':isNode?'本期暂无隧道流量':'本期暂无明细，连接后自动采样'))
      return
    }
    const fragment=document.createDocumentFragment()
    for(const r of filtered.slice(0,visibleLimit)){
      const row=element('div','rankRow')
      const cell=element('div','rankName')
      const name=element('span','',r.key)
      name.title=r.key
      const track=element('div','track'),fill=element('i','')
      const total=saved?a.direct:base
      fill.style.width=(total?Math.min(100,r.total/total*100):0)+'%'
      track.append(fill);cell.append(name,track)
      row.append(cell)
      const way=candidate?'代理':r.direct&&r.proxy?'混合':r.direct?'直连':'代理'
      const caption=saved?'直连':isNode?'↓ '+bytes(r.down)+'   ↑ '+bytes(r.up):way
      const route=element('span',isNode?'nodeAmounts':caption==='代理'?'via proxy':'via',caption)
      if(!saved)route.title='↓ '+bytes(r.down)+'  ↑ '+bytes(r.up)
      row.append(route,element('strong','',bytes(r.total)),element('small','',pct(r.total,total)))
      if(candidate){
        const b=element('button','outline','设为直连')
        b.onclick=()=>suggest(r.key);row.append(b)
      }
      fragment.append(row)
    }
    if(filtered.length>visibleLimit){
      const more=element('button','outline','继续显示 · 剩余 '+(filtered.length-visibleLimit)+' 条')
      more.onclick=()=>{visibleLimit+=100;render()}
      fragment.append(more)
    }
    list.replaceChildren(fragment)
  }
  function render(refresh=false){
    if($('usage').hidden)return
    const now=new Date()
    const a=aggregate(db,anchor||now,span)
    const current=+a.start===+bounds(now,span)[0]
    const first=move(midnight(now),-31,'day')
    $('prevDate').disabled=+a.start<=+first
    $('nextDate').disabled=$('goToday').disabled=current
    for(const b of document.querySelectorAll('[data-span]'))b.setAttribute('aria-pressed',String(b.dataset.span===span))
    $('periodLabel').textContent=span==='month'?a.start.getFullYear()+'年'+(a.start.getMonth()+1)+'月':
      span==='week'?md(a.start)+' – '+md(move(a.end,-1,'day')):a.start.getFullYear()+'年'+md(a.start)
    $('sumLabel').textContent=(current?{day:'今日',week:'本周',month:'本月'}[span]:'期间')+'隧道流量'
    $('sumBytes').textContent=bytes(a.up+a.down)
    $('sumDown').textContent='↓ '+bytes(a.down);$('sumUp').textContent='↑ '+bytes(a.up)
    const total=a.proxy+a.direct
    $('ring').style.setProperty('--angle',total?(a.proxy/total*360)+'deg':'0deg')
    $('ring').classList.toggle('noSamples',!total)
    $('ring').firstChild.textContent=total?Math.round(100*a.proxy/total)+'%':'—'
    for(const key of ['proxy','direct']){
      $(key+'Bytes').textContent=a.samples?bytes(a[key]):'—'
      $(key+'Pct').textContent=pct(a[key],total)
    }
    $('sampleState').textContent=(+a.start<+first?'仅含最近 32 天':running()&&current?meter.status||'等待采样':'本地记录')+' · 明细可能不全'
    if(!refresh||!$('bars').matches(':hover'))chart(a,kind==='saved')
    rank(a,refresh)
  }
  return render
}
