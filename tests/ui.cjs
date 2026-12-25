// Frontend regression test. Only the IPC boundary is mocked, no real nodes.
const {chromium}=require('playwright')
const {strict:assert}=require('node:assert')
const path=require('node:path')
;(async()=>{
  const browser=await chromium.launch({channel:'msedge',headless:true})
  try{
    const p=await browser.newPage({viewport:{width:1000,height:714}})
    const errors=[]
    p.on('pageerror',e=>errors.push(e.message))
    await p.route('**/*',route=>{
      const key=new URL(route.request().url()).pathname.slice(1)
      if(['index.html','app.js','usage.js','ledger.js','usage.css','style.css','logo.svg'].includes(key))return route.fulfill({path:path.resolve('ui',key)})
      return route.abort()
    })
    await p.addInitScript(()=>{
      let running=false
      window.__TAURI__={core:{invoke:async(cmd,args)=>{
        if(cmd==='load_profiles')return JSON.parse(localStorage.getItem('store'))
        if(cmd==='save_profiles')return localStorage.setItem('store',JSON.stringify(args.profiles))
        if(cmd==='parse_links')return args.text.split('\n').map((link,i)=>({link,name:'测试 '+i,host:'test.example',port:443,ip:'10.9.0.2/24',paths:4,fec:true,group:''}))
        if(cmd==='engine'){
          if(args.request.op!=='status')running=args.request.op==='start'
          return {running,secure:running,up:100,down:900,rtt:42,lan:'网卡 #8 · 发现路由 3/3',paths:[{id:1,active:true,sent:2,received:1,rtt_ms:30}]}
        }
        if(cmd==='speed_test')return 1048576
        throw Error(cmd)
      }}}
    })
    p.setDefaultTimeout(4000)
    await p.goto('https://localhost/index.html')
    assert.equal(await p.locator('header img, header strong').count(),0)
    const power=p.getByRole('switch',{name:'连接',exact:true})
    const knob=()=>power.locator('span').evaluate(e=>[getComputedStyle(e).backgroundColor,getComputedStyle(e,'::after').transform])
    assert(await power.isDisabled())
    assert.equal(await power.getAttribute('aria-checked'),'false')
    const off=await knob()
    await p.click('#import');await p.fill('#links','tsubasa://first\ntsubasa://second');await p.click('#ok')
    assert.equal(await p.locator('#rows button').count(),2)
    await p.click('#addGroup');await p.fill('#value','自建');await p.click('#ok')
    await p.locator('#groups button').first().click()
    await p.locator('#rows button').first().click({button:'right'})
    await p.locator('#menu button').last().click()
    assert.match(await p.locator('#groups button').last().textContent(),/自建 1/)
    await p.locator('#rows button').first().press('Enter')
    await p.waitForSelector('.live')
    await p.click('#details');assert.match(await p.textContent('#output'),/30 ms/)
    assert.match(await p.textContent('#output'),/发现路由 3\/3/)
    assert.equal(await power.getAttribute('aria-checked'),'true')
    assert.equal(await power.getAttribute('title'),'关闭')
    const on=await knob()
    assert.notEqual(on[0],off[0])
    assert.match(on[1],/20, 0\)$/)
    await p.screenshot({path:'.tools/power-on.png'})
    await p.click('#test');assert.match(await p.textContent('#speed'),/1.00 MB/)
    await p.locator('#rows button').last().press('Enter')
    await p.waitForSelector('.live');assert.equal(await p.textContent('#current'),'测试 1')
    await power.click()
    await p.waitForSelector('#power[aria-checked=false]')
    await p.emulateMedia({reducedMotion:'reduce',colorScheme:'dark'})
    await power.press('Space')
    await p.waitForSelector('#power[aria-checked=true]')
    await p.screenshot({path:'.tools/power-dark.png'})
    await power.click()
    await p.waitForSelector('#power[aria-checked=false]')
    await p.emulateMedia({reducedMotion:'no-preference',colorScheme:'light'})
    await p.click('#global')
    await p.locator('#split').press('ArrowUp')
    await p.reload();await p.waitForSelector('#rows button')
    assert.equal(await p.locator('#rows button').count(),2)
    assert.equal(await p.getAttribute('#split','aria-valuenow'),'208')
    await p.setViewportSize({width:720,height:650})
    await p.locator('#rows button').first().click()
    assert.deepEqual(await knob(),off)
    assert.equal(await power.getAttribute('title'),'启动')
    for(const id of ['body','#connection','aside']){
      assert(await p.locator(id).evaluate(e=>e.scrollWidth<=e.clientWidth+1&&e.scrollHeight<=e.clientHeight+1),id)
    }
    await p.screenshot({path:'.tools/layout.png'})
    await p.locator('#pages button').nth(1).click()
    assert.match(await p.textContent('#rankList'),/暂无/)
    await p.click('[data-kind=nodes]')
    assert.match(await p.textContent('#rankList'),/测试/)
    await p.evaluate(()=>{
      const v=JSON.parse(localStorage.getItem('store')),MB=1048576
      const now=new Date(),day=[now.getFullYear(),now.getMonth()+1,now.getDate()].join('-'),time=+now
      v.usage=[{day,time,id:v.nodes[0].id,name:'测试',down:477.7*MB,up:31.5*MB}]
      const example=(key,n,p=true)=>({key,up:0,down:n*MB,proxy:p?n*MB:0,direct:p?0:n*MB,cn:key==='music.example.cn'?n*MB:0})
      v.book=[{day,time,samples:24,hours:[0,0,1,0,4,0,1,1,4,3,8,18,35,20,50,130,55,27,9,0,0,6,12,0].map(n=>n*MB),proxy:472.9*MB,direct:36.3*MB,
        hosts:[example('video.example.org',320),example('music.example.cn',100),example('downloads.example.net',52.9),example('direct.example.cn',36.3,false)],
        apps:[example('msedge.exe',320),example('Local app',36.3,false)]}]
      localStorage.setItem('store',JSON.stringify(v))
    })
    await p.reload();await p.waitForSelector('#rows button')
    await p.locator('#pages button').nth(1).click()
    assert.equal(await p.textContent('#sumBytes'),'509.2 MB')
    assert.equal(await p.textContent('#proxyPct'),'92.9%')
    for(const [width,height] of [[720,650],[1000,714]]){
      await p.setViewportSize({width,height})
      await p.screenshot({path:'.tools/usage-'+width+'.png'})
      for(const id of ['#usage','.usageTop','.distribution','.rankTop','#rankList']){
        assert(await p.locator(id).evaluate(e=>e.scrollWidth<=e.clientWidth+1),id)
      }
    }
    await p.fill('#rankSearch','MUSIC')
    assert.equal(await p.locator('.rankRow').count(),1)
    await p.click('[data-kind=apps]');assert.match(await p.textContent('#rankList'),/msedge/)
    await p.click('[data-span=week]');assert.equal(await p.locator('.barColumn').count(),7)
    await p.click('[data-kind=saved]');assert.match(await p.textContent('#rankNote'),/36.3 MB/)
    await p.click('#prevDate');assert.equal(await p.textContent('#sumBytes'),'0 B')
    assert.match(await p.textContent('#rankNote'),/累计 36.3 MB/)
    await p.click('#goToday');await p.click('[data-span=month]')
    assert((await p.locator('.barColumn').count())>=28)
    await p.click('[data-kind=suggest]')
    await p.click('.rankRow button');await p.click('#ok')
    await p.waitForSelector('#modal',{state:'hidden'})
    await p.locator('#pages button').last().click()
    assert.equal(await p.inputValue('#direct'),'=music.example.cn')
    assert(await p.isChecked('#lanCheck'))
    await p.uncheck('#lanCheck')
    await p.click('#clearHistory');await p.click('#ok')
    await p.waitForSelector('#modal',{state:'hidden'})
    await p.reload();await p.waitForSelector('#rows button')
    await p.locator('#pages button').last().click()
    assert(!await p.isChecked('#lanCheck'))
    await p.locator('#pages button').nth(1).click()
    assert.equal(await p.textContent('#sumBytes'),'0 B')
    // Profiles from v0.1 have no flow samples. Retain their node totals,
    // without treating the import date as an hourly traffic sample.
    await p.evaluate(()=>{
      const v=JSON.parse(localStorage.getItem('store')),d=new Date()
      delete v.book;delete v.lan;delete v.details
      v.direct=[]
      v.usage=[{id:v.nodes[0].id,name:'旧节点',time:+d,day:[d.getFullYear(),d.getMonth()+1,d.getDate()].join('-'),up:0,down:2097152}]
      localStorage.setItem('store',JSON.stringify(v))
    })
    await p.reload();await p.waitForSelector('#rows button')
    await p.locator('#pages button').nth(1).click()
    assert.equal(await p.textContent('#sumBytes'),'2.0 MB')
    assert.equal(await p.textContent('#proxyPct'),'—')
    assert.match(await p.textContent('#barHint'),/旧记录/)
    // A failed read must not turn into an empty vault write on startup.
    await p.evaluate(()=>localStorage.setItem('store','unreadable'))
    await p.reload()
    await p.locator('#output').getByText('读取节点库失败').waitFor()
    for(const id of ['import','addGroup','power','saveRules','clearHistory']){
      assert(await p.isDisabled('#'+id),id)
    }
    assert.equal(await p.evaluate(()=>localStorage.getItem('store')),'unreadable')
    assert.deepEqual(errors,[])
    console.log('UI smoke test passed')
  }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1})
