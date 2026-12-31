// node tools/default-policy.cjs <wayne-anti.route.json> <decompiled rule sets directory>
const fs=require('node:fs'),path=require('node:path')
const read=p=>JSON.parse(fs.readFileSync(p,'utf8'))
const src=read(process.argv[2])
const names=['协议识别','DNS 接管','私有地址','局域网','腾讯服务','腾讯域名库','邮箱与办公','常用国内服务','STUN','UDP 端口','AI 服务','服务关键词','服务域名','指定主机','服务网段','广告过滤','国内地址与域名']
const fields=['domain','domain_suffix','domain_keyword','domain_regex','ip_cidr']
if(src.rules.length!==names.length||src.default_outbound!=='proxy')throw Error('Review upstream rule order')
const seen=new Set(),out=[]
function add(label,rule) {
  const data={}
  for(const [key,val] of Object.entries(rule)){
    if(!fields.includes(key)){data[key]=val;continue}
    const list=[val].flat().filter(v=>{
      const id=JSON.stringify([key,v])
      if(seen.has(id))return false
      seen.add(id);return true
    })
    if(list.length)data[key]=list
  }
  if(Object.keys(data).some(k=>!['action','outbound'].includes(k)))out.push([label,data])
}
src.rules.forEach(({rule_set,...r},i)=>{
  if(!rule_set)return add(names[i],r)
  for(const tag of rule_set){
    if(!/^geo(site|ip)-[a-z@-]+$/.test(tag))throw Error(tag)
    for(const rules of read(path.join(process.argv[3],tag+'.json')).rules){
      if(Object.keys(rules).some(k=>!fields.includes(k)))throw Error(tag)
      add(tag==='geoip-cn'?'国内 IP':tag.startsWith('geosite-geo')||tag==='geosite-cn'?'国内域名':names[i],{...r,...rules})
    }
  }
})
fs.writeFileSync('engine/default-policy.json',JSON.stringify(out)+'\n')
console.log('Unique address conditions:',seen.size)
