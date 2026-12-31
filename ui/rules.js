import {browserRules} from './preset.js'
const kinds={domain:'精确域名',suffix:'域名后缀',keyword:'域名关键词',cidr:'IP / 网段'}
const actions={proxy:'代理',direct:'直连',reject:'拒绝'}
const legacyRule=d=>({kind:d.startsWith('=')?'domain':'suffix',value:d.replace(/^=/,''),enabled:true,action:'direct'})

export function setupRules({$,el,button,modal,input,confirmAction,invoke,notify,save,panel,store,mode,locked,active,enable}){
  let seq=0, tested=false
  const result=$('ruleResult'),target=$('ruleTarget'),list=$('ruleList')
  function badge(action){
    return el('span',actions[action]||({sniff:'识别','hijack-dns':'接管'})[action]||'智能','ruleBadge '+action)
  }
  const preset=browserRules({$,el,button,badge,invoke,actions,store})
  let tabChosen=false
  function tab(v){tabChosen=true;preset.show(v);if(!v)rows()}
  function legacyChange(d){
    const db=store()
    if($('direct').value!==db.direct.join('\n'))throw '请先回到设置保存白名单草稿'
    db.direct=db.direct.filter(v=>v!==d)
    $('direct').value=db.direct.join('\n')
  }
  function commit(persist=true){
    if(persist)save()
    panel()
    refresh()
  }
  async function put(rule,{index,legacy,quick=false}={}){
    if(locked())throw '请稍后再修改规则'
    const clean=await invoke('normalize_rule',{rule})
    if(locked())throw '连接状态已变化，请稍后再修改'
    const db=store()
    const existing=db.rules.findIndex(r=>r.kind===clean.kind&&r.value===clean.value)
    if(quick&&existing>=0)index=existing
    if(existing>=0&&existing!==index)throw '已有相同匹配条件，请编辑第 '+(existing+1)+' 条'
    if(index==null&&db.rules.length>=500)throw '最多支持 500 条自定义规则'
    if(legacy)legacyChange(legacy)
    if(quick){
      if(index!=null)db.rules.splice(index,1)
      db.rules.unshift(clean)
    }else if(index!=null)db.rules[index]=clean
    else db.rules.push(clean)
    $('ruleFilter').value=''
    tab(false);commit(quick)
    if(quick)list.scrollTop=0
    else if(index==null)list.scrollTop=list.scrollHeight
  }
  function edit(index,legacy){
    const r=legacy?legacyRule(legacy):store().rules[index]
    modal(r?'编辑规则':'添加规则','匹配内容','',value=>put({
      kind:kind.value,action:action.value,value,enabled:r?.enabled??true
    },{index,legacy}),r?.value||'')
    const grid=el('div','','fields')
    $('extra').append(grid)
    function choose(label,map,value){
      const ctrl=input(grid,label,'',Object.keys(map))
      for(const o of ctrl.options)o.textContent=map[o.value]
      ctrl.value=value
      return ctrl
    }
    const kind=choose('匹配类型',kinds,r?.kind||'domain')
    const action=choose('动作',actions,r?.action||'proxy')
    const hint=el('p','')
    $('extra').append(hint)
    kind.onchange=()=>{
      hint.textContent=({domain:'只匹配填写的域名，如 www.example.com',suffix:'同时匹配根域名和子域名，如 example.com',keyword:'匹配域名中包含的文字，如 example',cidr:'支持单个 IPv4、IPv6 或网段，如 192.168.1.0/24'})[kind.value]
    }
    kind.onchange()
    if(legacy)$('extra').append(el('p','保存后移出直连白名单，加入自定义规则末尾。'))
  }
  function quickButton(data,key){
    const b=button(actions[key],async()=>{
      try{
        await put({kind:data.kind,value:data.target,action:key,enabled:true},{quick:true})
      }catch(e){notify(String(e))}
    })
    b.title='仅将 '+data.target+' 设为'+actions[key]+'，并置顶'
    b.disabled=locked()
    return b
  }
  async function test(){
    const id=++seq
    tested=true
    const {rules,direct,ai}=store()
    result.replaceChildren()
    list.querySelector('.matched')?.classList.remove('matched')
    try{
      const protocol=$('ruleProto').value
      const args={input:target.value,rules,direct,mode:mode(),ai,preset:store().preset,protocol,port:protocol==='udp'?Number($('rulePort').value):null}
      const live=active()
      const session=live&&(live.preset!==args.preset||JSON.stringify([live.rules,live.direct])!==JSON.stringify([rules,direct]))?live:null
      const [data,current]=await Promise.all([invoke('test_rule',args),
        session&&args.mode==='strict'?invoke('test_rule',{...args,direct:session.direct,rules:session.rules,preset:session.preset}):null])
      if(id!==seq)return
      const head=el('div','','testRow'),text=el('div','','testReason')
      text.append(el('strong',data.target),el('small',(current?'下次连接 · ':'')+data.reason))
      if(current)text.append(el('small','当前配置 · '+actions[current.action]+' · '+current.reason))
      let reveal
      if(data.builtin){
        reveal=async()=>{await preset.load();if(seq===id){tab(true);preset.locate(data.builtin)}}

      }else if(data.index!=null||data.legacy)tab(false)
      const match=[...list.children].find(row=>row.dataset.key===(data.legacy?'l'+data.legacy:'r'+data.index))
      if(match){match.classList.add('matched');match.scrollIntoView({block:'nearest'})}
      if(data.preview)text.append(el('small','分流预览 · '+actions[data.preview.action]+' · '+data.preview.reason))
      head.append(badge(data.action),text)
      if(reveal)head.append(button('定位规则',reveal))
      if(data.index!=null||data.legacy){
        const b=button(data.preview?'编辑预览规则':'编辑命中规则',()=>edit(data.index,data.legacy))
        b.disabled=locked();head.append(b)
      }
      const quick=el('div','','ruleQuick')
      quick.append(el('small',data.kind==='cidr'?'仅此 IP · 置顶':'仅此域名 · 置顶'))
      for(const k of Object.keys(actions))quick.append(quickButton(data,k))
      result.append(head,quick)
      if(reveal&&preset.open)await reveal()
      else if(match)match.scrollIntoView({block:'nearest'})
    }catch(e){if(id===seq)result.append(el('span',String(e),'ruleError'))}
  }
  function rows(){
    if(preset.open){preset.paint();return}
    const db=store(),q=$('ruleFilter').value.trim().toLowerCase()
    const fragment=document.createDocumentFragment()
    function addRow(r,i,d){
      if(q&&![r.value,kinds[r.kind],actions[r.action],r.action].some(t=>t.includes(q)))return
      const row=el('div','','ruleLine'+(r.enabled?'':' inactive'))
      row.dataset.key=d?'l'+d:'r'+i
      const value=el('span',r.value,'ruleValue')
      value.title=r.value
      const ops=el('div','','ruleOps')
      function op(label,fn,disabled=false){
        const b=button(label,fn)
        b.disabled=locked()||disabled;ops.append(b)
        return b
      }
      if(d)row.append(el('small','名单'))
      else{
        const check=el('input','')
        check.type='checkbox';check.checked=r.enabled;check.disabled=locked()
        check.setAttribute('aria-label','启用 '+r.value)
        check.onchange=()=>{r.enabled=check.checked;commit()}
        const toggle=el('label','','ruleToggle')
        toggle.append(check,el('small',String(i+1)))
        row.append(toggle)
        for(const delta of [-1,1]){
          const j=i+delta
          const b=op(delta<0?'↑':'↓',()=>{
            db.rules.splice(j,0,...db.rules.splice(i,1));commit()
          },j<0||j>=db.rules.length||!!q)
          b.title=q?'清空筛选后排序':delta<0?'上移':'下移'
        }
      }
      op('编辑',()=>edit(i,d))
      op('删除',()=>confirmAction('删除'+(d?'白名单中的 ':'规则 ')+r.value+'？',()=>{
        if(locked())throw '请稍后再修改规则'
        if(d)legacyChange(d)
        else db.rules.splice(i,1)
        commit(false)
      }))
      row.append(el('span',kinds[r.kind]),value,badge(r.action),ops)
      fragment.append(row)
    }
    db.rules.forEach((r,i)=>addRow(r,i))
    db.direct.forEach(d=>addRow(legacyRule(d),undefined,d))
    if(!fragment.childElementCount)fragment.append(el('div',q?'没有匹配的规则':'还没有分流规则，可先测试一个域名或 IP，再选择动作。','ruleEmpty'))
    list.replaceChildren(fragment)
    $('ruleCount').textContent=db.rules.filter(r=>r.enabled).length+' 条启用 · 白名单 '+db.direct.length+' 条'
  }
  function refresh(){
    const db=store(),m=mode()
    $('ruleEndHint').textContent=db.preset?'自定义 → 白名单 → 默认规则，首条命中生效':'自定义 → 白名单，首条命中生效'
    $('profileChoice').value=db.preset?'default':'manual'
    $('profileChoice').disabled=locked()
    if(!tabChosen)preset.show(db.preset&&!db.rules.length&&!db.direct.length)
    $('ruleMode').textContent=(db.ai?'AI 模式':m==='strict'?(db.preset?'规则模式':'自定义分流'):m==='global'?'全局模式':'智能分流')+(locked()?' · 暂不可编辑':m==='strict'?(active()?' · 编辑后重连生效':' · 下次连接生效'):' · 仅预览')
    $('ruleEnable').textContent=db.preset?'切换到默认配置':'切换到自定义分流'
    $('ruleEnable').hidden=db.ai||m==='strict'||locked()||!!active()
    $('ruleNew').disabled=locked()
    rows()
    if(tested)test()
  }
  $('ruleEnable').onclick=()=>{enable();refresh()}
  $('ruleNew').onclick=()=>edit()
  $('ruleTest').onsubmit=e=>{e.preventDefault();test()}
  target.oninput=()=>{++seq;tested=false;result.replaceChildren();list.querySelector('.matched')?.classList.remove('matched')}
  $('profileChoice').onchange=()=>{
    store().preset=$('profileChoice').value==='default'
    tab(store().preset);commit()
  }
  $('presetTab').onclick=()=>tab(true)
  $('manualTab').onclick=()=>tab(false)
  $('ruleProto').onchange=()=>{
    const udp=$('ruleProto').value==='udp'
    $('rulePort').hidden=!udp;$('rulePort').disabled=!udp;$('rulePort').required=udp
    target.oninput()
  }
  $('rulePort').oninput=target.oninput
  $('ruleFilter').oninput=()=>preset.open?preset.filter():rows()
  return refresh
}
