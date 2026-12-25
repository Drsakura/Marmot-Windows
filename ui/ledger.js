// The tunnel counters and application payloads are different measurements.
// Keep them separate. The original daily node history is read without conversion.
export const day=d=>[d.getFullYear(),d.getMonth()+1,d.getDate()].join('-')
export const midnight=d=>new Date(d.getFullYear(),d.getMonth(),d.getDate())
export function move(d,n,span){
  const v=midnight(d)
  if(span==='month')v.setMonth(v.getMonth()+n,1)
  else v.setDate(v.getDate()+n*(span==='week'?7:1))
  return v
}
export function bounds(d,span){
  const start=midnight(d)
  if(span==='month')start.setDate(1)
  if(span==='week')start.setDate(start.getDate()-(start.getDay()+6)%7)
  return [start,move(start,1,span)]
}
export const validHost=s=>s.length<=253&&s.includes('.')&&!/^[\d.]+$/.test(s)&&s.split('.').every(p=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(p))
export const covered=(rules,host)=>rules.some(r=>r==='='+host||r===host||host.endsWith('.'+r))
export function prune(db,now){
  const limit=move(now,-31,'day').getTime()
  db.usage=db.usage.filter(r=>r.time>=limit)
  db.book=db.book.filter(r=>r.time>=limit)
}
const safe=n=>Number.isSafeInteger(n)&&n>=0
const delta=(n,previous=0)=>n>=previous?n-previous:n
const other='其他（已合并）'
function accumulate(rows,key,up,down,proxy,match,limit){
  if(!key)key='未识别'
  let r=rows.find(v=>v.key===key)
  if(!r&&rows.length>=limit){key=other;r=rows.find(v=>v.key===other);match=false}
  if(!r){r={key,up:0,down:0,proxy:0,direct:0,cn:0};rows.push(r)}
  r.up+=up;r.down+=down
  r[proxy?'proxy':'direct']+=up+down
  if(proxy&&match&&validHost(key))r.cn+=up+down
}
export class Samples{
  previous=new Map()
  status=''
  reset(){this.previous.clear();this.status=''}
  record(db,node,s,previous,now=new Date()){
    const date=day(now),time=now.getTime()
    let book=db.book.find(r=>r.day===date)
    if(!book){
      prune(db,now)
      book={day:date,time,hours:Array(24).fill(0),hosts:[],apps:[],proxy:0,direct:0,samples:0}
      db.book.push(book)
    }
    let up=0,down=0
    if(safe(s.up)&&safe(s.down)){
      up=delta(s.up,previous?.up);down=delta(s.down,previous?.down)
      if(up||down){
        let v=db.usage.find(r=>r.day===date&&r.id===node.id)
        if(!v){v={day:date,time,id:node.id,name:node.name,up:0,down:0};db.usage.push(v)}
        v.up+=up;v.down+=down
        book.hours[now.getHours()]+=up+down
      }
    }
    const batch=s.traffic
    if(!Array.isArray(batch?.rows)){
      this.status='明细不可用'
      return {up,down}
    }
    this.status=batch.partial?'部分连接未计量':'正在采样'
    book.samples++
    const next=new Map()
    for(const [id,name,app,proxy,tx,rx,match] of batch.rows){
      if(!safe(tx)||!safe(rx)||next.has(id))continue
      next.set(id,[tx,rx])
      const old=this.previous.get(id)
      // Windows sockets can predate this connection. Begin at their first observation.
      if(!old&&id.startsWith('w'))continue
      const u=delta(tx,old?.[0]),d=delta(rx,old?.[1])
      if(!u&&!d)continue
      book[proxy?'proxy':'direct']+=u+d
      accumulate(book.hosts,name,u,d,proxy,match,240)
      accumulate(book.apps,app,u,d,proxy,false,100)
    }
    // A truncated snapshot is not evidence that a connection has closed.
    // Preserve missing baselines until a full snapshot, bounded for long runs.
    if(batch.partial){
      for(const [id,counts] of this.previous){
        if(next.size>=12000)break
        if(!next.has(id))next.set(id,counts)
      }
    }
    this.previous=next
    return {up,down}
  }
}
export function aggregate(db,at,span){
  const [start,end]=bounds(at,span)
  const inside=r=>r.time>=+start&&r.time<+end
  const nodes=new Map(),hosts=new Map(),apps=new Map(),days=[]
  for(let d=start;d<end;d=move(d,1,'day'))days.push({key:day(d),date:d,total:0,direct:0,samples:0})
  let up=0,down=0,proxy=0,direct=0,hours=Array(24).fill(0),samples=0
  function merge(map,key,name,v){
    const row=map.get(key)||{key:name,up:0,down:0,proxy:0,direct:0,cn:0}
    for(const field of ['up','down','proxy','direct','cn'])row[field]+=v[field]||0
    row.total=row.up+row.down
    map.set(key,row)
  }
  for(const v of db.usage.filter(inside)){
    up+=v.up;down+=v.down
    merge(nodes,v.id,db.nodes.find(n=>n.id===v.id)?.name||v.name,v)
    const d=days.find(d=>d.key===v.day)
    if(d)d.total+=v.up+v.down
  }
  for(const b of db.book.filter(inside)){
    const d=days.find(d=>d.key===b.day)
    if(!d)continue
    d.direct+=b.direct;d.samples+=b.samples
    proxy+=b.proxy;direct+=b.direct;samples+=b.samples
    b.hours.forEach((n,i)=>hours[i]+=n)
    for(const v of b.hosts)merge(hosts,v.key,v.key,v)
    for(const v of b.apps)merge(apps,v.key.toLowerCase(),v.key,v)
  }
  return {start,end,up,down,proxy,direct,hours,days,nodes,hosts,apps,samples}
}
