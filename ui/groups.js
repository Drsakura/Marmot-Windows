// The empty view shows everything. The empty stored group means unassigned.
export const unassigned='未分组'
export const viewName=g=>g||'所有分组'
export const viewFor=g=>g||unassigned
export const destination=g=>g===unassigned?'':g
export const inView=(n,g)=>!g||(n.group||'')===destination(g)
export const targets=db=>['',...db.groups]
export function checkName(db,name,old){
  if(!name||name.length>64||['所有分组',unassigned].includes(name))throw '请输入有效的分组名称'
  if(name!==old&&db.groups.includes(name))throw '该分组名称已存在'
}
export function importNodes(db,items,target){
  if(!targets(db).includes(target))throw '该分组已不存在，请重新选择'
  const links=new Set(db.nodes.filter(n=>(n.group||'')===target).map(n=>n.link))
  const added=[]
  for(const item of items){
    if(links.has(item.link))continue
    added.push({...item,id:crypto.randomUUID(),group:target,manual:true})
    links.add(item.link)
  }
  if(!added.length)throw '该分组已有相同节点'
  db.nodes.push(...added)
  return added
}

// A legacy subscription has no manual flag. On first binding, mark existing
// local nodes explicitly so future refreshes can only replace feed entries.
export function planFeed(db,old,name,url,items){
  checkName(db,name,old)
  if(items && !items.length)throw '订阅没有可用节点，已保留原分组'
  const sub=old&&db.subscriptions.find(s=>s.group===old)
  const existing=old?db.nodes.filter(n=>n.group===old):[]
  const manual=existing.filter(n=>!sub||n.manual)
  const localLinks=new Set(manual.map(n=>n.link))
  const previous=new Map(existing.filter(n=>sub&&!n.manual).map(n=>[n.link,n]))
  const fresh=new Map()
  for(const item of items||previous.values()){
    if(localLinks.has(item.link)||fresh.has(item.link))continue
    fresh.set(item.link,previous.get(item.link)||{...item,id:crypto.randomUUID(),group:name})
  }
  const nodes=[]
  let inserted=false,removed=0
  for(const n of db.nodes){
    if(!old||n.group!==old)nodes.push(n)
    else if(!sub||n.manual)nodes.push({...n,manual:true,group:name})
    else{
      if(!fresh.has(n.link))removed++
      if(!inserted){nodes.push(...fresh.values());inserted=true}
    }
  }
  if(!inserted)nodes.push(...fresh.values())
  const updated={group:name,url,time:items?Date.now():sub?.url===url?sub.time:null}
  const subscriptions=sub?db.subscriptions.map(s=>s===sub?updated:s):[...db.subscriptions,updated]
  const groups=old?db.groups.map(g=>g===old?name:g):[...db.groups,name]
  const changes={nodes,subscriptions,groups}
  if(new TextEncoder().encode(JSON.stringify({...db,...changes})).length>7500000)throw '节点库过大，请减少订阅数量'
  const added=[...fresh.keys()].filter(link=>!previous.has(link)).length
  return {changes,added,removed,kept:manual.length,total:fresh.size,duplicates:(items?.length??fresh.size)-fresh.size}
}
