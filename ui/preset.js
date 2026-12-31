const types={domain:'精确域名',domain_suffix:'域名后缀',domain_keyword:'域名关键词',ip_cidr:'IP / 网段',domain_regex:'域名正则',port:'UDP 端口',protocol:'协议'}
export function browserRules({$,el,button,badge,invoke,actions,store}){
  const group=$('ruleGroup'),list=$('ruleList'),filter=$('ruleFilter'),size=80
  let data=[],loading=null,page=0,match=null,error='',open=false
  const labels=$('ruleLabels'),original=[...labels.children].map(c=>c.textContent)
  function load(){
    if(loading)return loading
    loading=invoke('default_rules').then(groups=>{
      group.replaceChildren(new Option('全部分类',''))
      const flat=[]
      groups.forEach(([label,r],i)=>{
        const action=r.outbound||r.action
        function add(field,value){flat.push({group:i,label,field,value:String(value),action})}
        if(r.sniffer)add('sniff',r.sniffer.join(' / '))
        else if(r.ip_is_private)add('private','私有 IP')
        else for(const key of Object.keys(types))if(r[key]!=null)for(const v of [r[key]].flat())add(key,v)
        if(![...group.options].some(o=>o.value===label))group.add(new Option(label,label))
      })
      data=flat
    }).catch(()=>{error='无法读取默认配置';loading=null}).finally(()=>{if(open)paint()})
    return loading
  }
  function locate(hit){
    match=hit
    filter.value='';group.value=''
    const idx=data.findIndex(r=>same(r))
    page=Math.max(0,Math.floor(idx/size))
    paint()
    const row=list.querySelector('.matched')
    if(row)list.scrollTop=row.getBoundingClientRect().top-list.getBoundingClientRect().top-(list.clientHeight-row.offsetHeight)/2
  }
  function same(r){return r.group===match?.group&&r.field===match.field&&r.value===match.value}
  function paint(){
    if(!open)return
    const q=filter.value.trim().toLowerCase()
    const rows=data.filter(r=>(!group.value||r.label===group.value)&&(!q||[r.label,r.value,types[r.field],actions[r.action],r.action].some(t=>t?.toLowerCase().includes(q))))
    const pages=Math.max(1,Math.ceil(rows.length/size))
    page=Math.min(page,pages-1)
    const frag=document.createDocumentFragment()
    for(const r of rows.slice(page*size,(page+1)*size)){
      const line=el('div','','ruleLine presetRow'+(same(r)?' matched':''))
      const name=el('span',r.value,'ruleValue');name.title=r.value
      const op=el('div','','ruleOps')
      if(['domain','domain_suffix','ip_cidr'].includes(r.field))op.append(button('测试',()=>{
        $('ruleTarget').value=r.value.startsWith('.')?'www'+r.value:r.value.split('/')[0]
        $('ruleProto').value='';$('ruleProto').onchange()
        $('ruleTest').requestSubmit()
      }))
      line.append(el('span',r.label),el('small',types[r.field]||'系统'),name,badge(r.action),op)
      frag.append(line)
    }
    if(!rows.length)frag.append(el('div',error||(data.length?'没有匹配的默认规则':'正在加载规则…'),'ruleEmpty'))
    list.replaceChildren(frag);list.scrollTop=0
    $('ruleCount').textContent=rows.length.toLocaleString()+' 条'
    $('pageNumber').textContent=(page+1)+' / '+pages
    $('prevRule').disabled=!page;$('nextRule').disabled=page+1>=pages
    $('presetInfo').textContent=(store().preset?'默认配置 · 只读，测试后可添加自定义覆盖':'预览中 · 选择默认配置后启用')+'　·　DNS 默认经代理，国内域名直连解析'
  }
  function show(v){
    if(open!==v){page=0;filter.value='';group.value=''}
    open=v
    labels.classList.toggle('presetRow',v)
    labels.replaceChildren(...(v?['分类','类型','匹配内容','动作','操作']:original).map(x=>el('span',x)))
    for(const id of ['ruleGroup','presetInfo','presetPager'])$(id).hidden=!v
    $('presetTab').classList.toggle('active',v)
    $('manualTab').classList.toggle('active',!v)
    if(v){load();paint()}
  }
  $('prevRule').onclick=()=>{page--;paint()}
  $('nextRule').onclick=()=>{page++;paint()}
  group.onchange=()=>{page=0;paint()}
  return {show,load,locate,paint,get open(){return open},filter(){page=0;paint()}}
}
