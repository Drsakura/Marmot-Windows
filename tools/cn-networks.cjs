// Derive the local candidate index from yamabiko v310.34 internal/countries/networks.gz.
// Required Notice: Copyright 2026 AFK-in-RL (https://github.com/AFK-in-RL)
// PolyForm Noncommercial 1.0.0. Preserve the original five-byte network records.
const fs=require('node:fs')
const data=require('node:zlib').gunzipSync(fs.readFileSync(process.argv[2]))
let found=false
for(let i=0;i<data.length;){
  const end=i+10+5*data.readUInt32BE(i+6)
  if(end>data.length)throw Error('Bad country data')
  if(data.toString('ascii',i,i+2).toLowerCase()==='cn'){
    const cn=data.subarray(i+10,end)
    let previous=-1
    for(let j=0;j<cn.length;j+=5){
      const v=cn.readUInt32BE(j)
      if(v<=previous||cn[j+4]>32||!cn[j+4])throw Error('Bad prefix')
      previous=v
    }
    fs.writeFileSync('engine/cn-v4.bin',cn)
    console.log(cn.length/5,'IPv4 prefixes')
    found=true
  }
  i=end
}
if(!found)throw Error('CN records missing')
