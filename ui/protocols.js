const types={
  'Shadowsocks':'ss','VMess':'vmess','Hysteria 2 (HY2)':'hy2','Hysteria 1':'hysteria',
  'TUIC v5':'tuic','AnyTLS':'anytls','Snell':'snell','ShadowTLS + SS':'shadowtls',
  'WireGuard':'wg','SSH':'ssh','Naive HTTPS':'naive+https','Naive QUIC':'naive+quic',
  'SOCKS5':'socks5','SOCKS4':'socks4','SOCKS4a':'socks4a','HTTP':'http','HTTPS':'https'
}
const schemes=new Set([...Object.values(types),'naive','socks','wireguard','hysteria2','vless','trojan','tsubasa'])
export const isNodeLink=text=>schemes.has(text.split('://',1)[0])&&text.includes('://')
export const isSubscription=text=>text.startsWith('https://')&&!text.includes('\n')&&!/^https:\/\/[^/?#]*@/.test(text)
const methods=['aes-256-gcm','aes-128-gcm','chacha20-ietf-poly1305','xchacha20-ietf-poly1305',
  '2022-blake3-aes-128-gcm','2022-blake3-aes-256-gcm','2022-blake3-chacha20-poly1305']

export function moreNodes({modal,el,input,add,$,targetPicker,destination}, initial='Shadowsocks'){
  const enc=encodeURIComponent
  let fields={}
  modal('添加节点','备注（可选）','',async name=>{
    const scheme=types[type.value],v={}
    for(const [k,f] of Object.entries(fields))if(!f.parentElement.hidden)v[k]=f.type==='password'?f.value:f.value.trim()
    let {server,port,user='',password='',...options}=v
    if(!server||/[\s/?#@\\]/.test(server)||!/^\d+$/.test(port)||+port<1||+port>65535)throw '请填写有效地址和端口'
    if(scheme==='vmess'){
      const json=JSON.stringify({v:'2',ps:name,add:server,port,id:user,...options})
      return add('vmess://'+btoa(String.fromCharCode(...new TextEncoder().encode(json))),destination(target.value))
    }
    if(server.includes(':')&&!server.startsWith('['))server='['+server+']'
    if(scheme==='ss'){user=options.method;delete options.method}
    if(options.obfs==='无')delete options.obfs
    const query=new URLSearchParams(Object.entries(options).filter(([,v])=>v!==''))
    const auth=enc(user)+(password?':'+enc(password):'')
    await add(scheme+'://'+(auth?auth+'@':'')+server+':'+port+(query.size?'?'+query:'')+'#'+enc(name),destination(target.value))
  })
  const type=input($('extra'),'协议','',Object.keys(types))
  type.value=initial
  const grid=el('div','','fields')
  $('extra').append(grid)
  type.onchange=()=>{
    fields={};grid.replaceChildren()
    const p=types[type.value]
    const field=(key,...args)=>fields[key]=input(grid,...args)
    const secret=(key,label)=>field(key,label,'','password')
    field('server','服务器地址',p==='wg'?'服务器 IP':'example.com')
    field('port','端口','','number').value=({wg:51820,http:80,ssh:22})[p]||(p.startsWith('socks')?1080:443)
    if(['hy2','hysteria','anytls','snell','shadowtls','wg'].includes(p))secret('user',p==='wg'?'本机私钥':p==='snell'?'PSK':'密码')
    else{
      if(p==='ss')field('method','加密方式','',methods)
      else field('user',p==='vmess'||p==='tuic'?'UUID':'用户名')
      if(!['socks4','socks4a','vmess'].includes(p))secret('password','密码')
    }
    if(p==='vmess'){
      field('net','传输','',['tcp','ws','grpc'])
      field('tls','安全','',['tls','none'])
      field('host','WS 主机名','可选');field('path','路径 / gRPC 服务名')
    }
    if(['hy2','hysteria','tuic','anytls','vmess','https','shadowtls','naive+https','naive+quic'].includes(p))field('sni','服务器名称（SNI）','可选')
    if(p==='hy2'){
      const obfs=field('obfs','混淆','',['无','salamander','gecko'])
      const key=secret('obfs-password','混淆密码')
      obfs.onchange=()=>key.parentElement.hidden=obfs.value==='无'
      obfs.onchange()
      field('mport','端口跳跃','可选，如 8000-8100')
      field('hop-interval','跳跃间隔（秒）','可选，至少 5 秒','number')
      field('alpn','ALPN','可选，如 h3')
    }
    if(p==='hy2'||p==='hysteria'){
      const hint=p==='hy2'?'可选':'必填'
      field('upmbps','上行 Mbps',hint,'number');field('downmbps','下行 Mbps',hint,'number')
    }
    if(p==='tuic'){
      field('congestion_control','拥塞控制','',['bbr','cubic','new_reno'])
      field('udp_relay_mode','UDP 转发','',['native','quic'])
    }
    if(p==='snell')field('version','版本','',['4','6'])
    if(p==='shadowtls'){
      field('version','版本','',['3','2'])
      field('method','SS 加密方式','',methods)
      secret('ss-password','SS 密码')
    }
    if(p==='ssh')field('host_key','服务器公钥','ssh-ed25519 …')
    if(p==='wg'){
      field('publickey','对端公钥');field('address','本机隧道地址','10.0.0.2/32')
      secret('presharedkey','预共享密钥（可选）');field('mtu','MTU','1408','number')
    }
  }
  const target=targetPicker()
  type.onchange()
}
