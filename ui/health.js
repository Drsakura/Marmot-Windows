const number=Number.isFinite
const fmt=n=>number(n)?n.toLocaleString('zh-CN'):'—'
const pct=n=>number(n)?n.toFixed(2)+'%':'—'
const clock=t=>new Date(t).toTimeString().slice(0,8)
const span=1800000
const sending=p=>p.active&&!p.dead
export const pathState=p=>p.dead?'中断':p.active?(p.active_in?'双向':'发送'):p.active_in?'接收':'备用'
export function activity(s,n){
  if(!n?.paths||!s.secure)return ''
  if(!s.paths?.length)return n.paths===1?'1/1':''
  const count=s.paths.filter(sending).length
  // The core can also report paths outside the configured concurrency.
  return count>n.paths?count+' 条':count+'/'+n.paths
}
export class Monitor {
  constructor(){
    this.history=[];this.events=[];this.breaks=0;this.retries=0;this.losses=new Map()
    this.phase='未连接';this.ever=false;this.outage=null;this.recovery=null;this.resetPaths()
  }
  resetPaths(){
    this.last=null;this.stall=null;this.probeAt=null;this.lastTime=null;this.started=null
  }
  event(t,msg){this.events.unshift([t,msg]);this.events.length=Math.min(100,this.events.length)}
  start(n,t,again=false){
    if(!again)Object.assign(this,new Monitor())
    else this.resetPaths()
    this.n=n;this.started=t;this.phase='握手中';this.online=true;this.end=null
    this.event(t,again?'自动重连 · 第 '+this.retries+' 次':'开始连接')
  }
  endSession(t){
    if(this.online){this.online=false;this.end=t;this.event(t,'结束连接');this.phase='已断开'}
  }
  gap(){
    this.stall=null;this.phase='状态未知'
  }
  sample(s,t){
    if(!this.online)return
    const old=this.last
    const paths=s.paths||[],any=paths.length>0
    const allDead=any&&paths.every(p=>p.dead)
    const native=this.n.protocol==='Tsubasa'||!this.n.protocol
    const broken=native&&(allDead||(!s.secure&&this.ever))
    if(s.gapMs>8000||t-this.lastTime>8000)this.gap()
    // Path selection varies with traffic. Only a lost session or all paths dead is an outage.
    this.phase=broken?'链路中断':!s.secure?'握手中':!native?'核心就绪':'已连接'
    if(s.secure)this.ever=true
    for(const p of paths){
      const prev=old?.paths?.find(x=>x.id===p.id)
      if(p.dead&&!prev?.dead)this.losses.set(p.id,(this.losses.get(p.id)||0)+1)
    }
    if(broken&&this.outage==null){
      this.breaks++;this.outage=t;this.event(t,allDead?'全部路径中断':'会话中断')
    }else if(this.outage!=null&&s.secure&&!allDead){
      this.recovery=(t-this.outage)/1000
      this.event(t,'路径恢复 · '+this.recovery.toFixed(1)+' 秒');this.outage=null
    }
    const progress=number(s.delivered)&&number(old?.delivered)?s.delivered!==old.delivered:number(s.down)&&number(old?.down)&&s.down!==old.down
    const retryHandshake=this.retries>0&&!s.secure&&this.outage!=null
    this.stall=(retryHandshake||allDead&&this.ever&&(number(s.down)||number(s.delivered))&&!progress)?(this.stall??t):null
    if(this.stall==null)this.probeAt=null
    this.lastTime=t;this.last=s
    const delta=key=>number(s[key])&&number(old?.[key])&&s[key]>=old[key]?s[key]-old[key]:null
    const total=delta('delivered'),repaired=delta('recovered')
    this.history.push({t,loss:this.n.fec===false||broken||s.delivered===0?null:s.loss,rtt:s.rtt>0?s.rtt:null,
      fec:total>0&&number(repaired)&&repaired<=total?100*repaired/total:null,broken})
    while(this.history[0]?.t<t-span)this.history.shift()
  }
  get alarm(){return this.phase==='链路中断'?this.phase:''}
  async probe(t,request){
    if(this.stall==null||this.retries>=3||t-this.stall<15000||this.probeAt!=null||!this.last?.secure)return
    const since=this.stall
    this.probeAt=t
    this.event(t,'正在检查 HTTPS 连通性')
    try{
      const ok=await request()
      if(this.stall!==since)return
      this.event(t,ok?'HTTPS 可达，暂不重连':'HTTPS 检查未通过')
      if(ok){this.stall=null;this.probeAt=null}
    }catch{
      if(this.stall===since){this.event(t,'无法确认核心状态，保留当前连接');this.stall=null;this.probeAt=null}
    }
  }
  shouldRetry(t){
    return this.retries<3&&this.stall!=null&&(!this.last?.secure||this.probeAt!=null)&&t-this.stall>=30000*2**this.retries
  }
}

export function diagnosticPage($,el){
  const m=new Monitor(),canvas=$('historyChart'),ctx=canvas.getContext('2d')
  let metric=0,hover=null
  const keys=['loss','rtt','fec']
  function plot(){
    if($('health').hidden)return
    const w=canvas.clientWidth,h=canvas.clientHeight,dpr=window.devicePixelRatio||1
    if(!w||!h)return
    canvas.width=w*dpr;canvas.height=h*dpr;ctx.scale(dpr,dpr)
    const color=name=>{canvas.style.color='var(--'+name+')';return getComputedStyle(canvas).color}
    const ink=color('mut'),line=color('line'),blue=color('blue')
    const k=keys[metric],data=m.history,unit=metric===1?' ms':'%'
    const good=data.filter(r=>number(r[k]))
    const end=m.end||data.at(-1)?.t||Date.now()
    const duration=Math.min(span,Math.max(60000,Math.ceil((end-(data[0]?.t??end))/60000)*60000))
    const left=54,right=w-12,top=10,base=h-23,max=metric===1?Math.max(50,Math.ceil(Math.max(...good.map(r=>r[k]))/50)*50):100
    const x=t=>right-(end-t)/duration*(right-left),y=v=>base-v/max*(base-top)
    ctx.font='11px Segoe UI';ctx.textAlign='right'
    for(const v of [0,max/2,max]){
      ctx.fillStyle=ink;ctx.fillText(v+unit,left-9,y(v)+3)
      ctx.fillStyle=line;ctx.fillRect(left,y(v),right-left,1)
    }
    for(let i=0;i<=4;i++){
      const t=end-duration*(1-i/4)
      ctx.textAlign=i===0?'left':i===4?'right':'center';ctx.fillStyle=ink;ctx.fillText(clock(t),x(t),h-4)
    }
    let prev
    ctx.lineWidth=1.8;ctx.strokeStyle=blue
    for(const r of data){
      if(r.broken){ctx.fillStyle='#d45b4670';ctx.fillRect(x(r.t)-1,top,Math.max(2,(right-left)*1000/duration),base-top)}
      if(number(r[k])){
        ctx.beginPath()
        if(prev&&number(prev[k])&&r.t-prev.t<4500)ctx.moveTo(x(prev.t),y(prev[k]))
        else ctx.moveTo(x(r.t)-1,y(r[k]))
        ctx.lineTo(x(r.t),y(r[k]));ctx.stroke()
      }
      prev=r
    }
    $('noChart').textContent=good.length?'':metric===2?'等待相邻两次有效交付计数':'暂无可用样本'
    const r=hover==null?good.at(-1):good.reduce((a,b)=>!a||Math.abs(x(b.t)-hover)<Math.abs(x(a.t)-hover)?b:a,null)
    if(r){ctx.fillStyle=blue;ctx.beginPath();ctx.arc(x(r.t),y(r[k]),3,0,7);ctx.fill()}
    $('chartPoint').textContent=r?clock(r.t)+'   '+r[k].toFixed(metric===1?0:2)+unit:''
  }
  ;[...$('chartSwitch').children].forEach((b,i)=>{b.classList.toggle('active',i===0);b.onclick=()=>{
    metric=i;for(const item of b.parentElement.children)item.classList.toggle('active',item===b);plot()
  }})
  canvas.onmousemove=e=>{hover=e.offsetX;plot()};canvas.onmouseleave=()=>{hover=null;plot()}
  window.addEventListener('resize',plot)
  function render(){
    if($('health').hidden)return
    const s=m.last||{},p=s.paths||[],n=m.n
    const native=n&&(!n.protocol||n.protocol==='Tsubasa')
    const ratio=n?.fec!==false&&s.delivered>0&&number(s.recovered)&&s.recovered<=s.delivered?100*s.recovered/s.delivered:null
    $('healthState').textContent=m.phase
    $('healthState').className=m.alarm?'bad':m.online&&s.secure&&m.phase!=='状态未知'?'good':''
    $('healthInfo').textContent=n?n.name+' · '+(native?'FEC '+(n.fec?'开':'关'):n.protocol)+(m.online?'':' · 上次连接'):'连接后开始采样'
    $('healthMetrics').replaceChildren(...[
      ['当前延迟',s.rtt>0?Math.round(s.rtt)+' ms':'—',s.minRtt>0?'最低 '+Math.round(s.minRtt)+' ms':'往返时间'],
      ['活跃路径',native&&activity(s,n)||'—',native?'发送中 / 配置数':'无路径数据'],
      ['原始丢包',n?.fec===false||m.alarm||s.delivered===0?'—':pct(s.loss),'下行恢复前'],
      ['FEC 补回',pct(ratio),native&&n.fec===false?'未启用':number(s.recovered)?fmt(s.recovered)+' 包':'—'],
      ['已交付',fmt(s.delivered),'累计包数']
    ].map(([title,v,hint])=>{
      const item=el('div',''),value=el('strong',v)
      value.title=v;item.append(el('small',title),value,el('small',hint));return item
    }))
    $('healthSummary').textContent='整条连接中断 '+m.breaks+' 次　最近恢复 '+(m.recovery!=null?m.recovery.toFixed(1)+' 秒':'—')+'　自动重连 '+m.retries+' 次'
    const body=$('pathData');body.replaceChildren()
    for(const path of p){
      const tr=el('tr','')
      const state=pathState(path)
      for(const val of [path.id,state,path.rtt_ms>0?path.rtt_ms+' ms':'—',pct(number(path.loss)?path.loss*100:null),pct(number(path.loss_in)?path.loss_in*100:null),fmt(path.sent),fmt(path.received),m.losses.get(path.id)||0])tr.append(el('td',val))
      tr.children[1].className=path.dead?(m.alarm?'bad':'muted'):path.active||path.active_in?'good':''
      body.append(tr)
    }
    if(!p.length){
      const tr=el('tr',''),td=el('td',!n?'连接 Tsubasa 节点后显示路径明细':!native?'当前协议未提供 Yamabiko 路径与 FEC 统计':'核心未提供多路径数据')
      td.colSpan=8;tr.append(td);body.append(tr)
    }
    $('healthNote').textContent=native?[
      p.length>n.paths?'核心上报 '+p.length+' 条路径记录，配置并发 '+n.paths+' 路。':'',
      n.paths>1?'活跃数只统计正在发送的路径，单条路径中断不代表断网。':'',
      n.fec===false?'':'原始丢包为滚动估计。FEC 补回占比按已交付包数计算，曲线按采样区间计算。'
    ].join(''):''
    $('healthList').replaceChildren(...m.events.map(([t,v])=>el('div',clock(t)+'　'+v)))
    plot()
  }
  return {m,render}
}
