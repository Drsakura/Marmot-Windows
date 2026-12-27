import assert from 'node:assert/strict'
import {planFeed,importNodes,inView,unassigned} from '../ui/groups.js'

const item=link=>({link,name:link})
const db={groups:['work','home'],nodes:[],subscriptions:[]}
const url='https://example.org/sub'
const [original]=importNodes(db,[item('a'),item('a')],'work')
importNodes(db,[item('a')],'home')
assert.equal(db.nodes.length,2)
assert.throws(()=>importNodes(db,[item('a')],'work'))
assert.throws(()=>importNodes(db,[item('a')],'missing'))
assert.equal(db.nodes.filter(n=>inView(n,unassigned)).length,0)
assert.equal(db.nodes.filter(n=>inView(n,'')).length,2)
const initial=planFeed(db,'work','work',url,[item('a'),item('b'),item('c')])
assert.equal(db.subscriptions.length,0)
assert.deepEqual([initial.added,initial.duplicates,initial.kept],[2,1,1])
Object.assign(db,initial.changes)
const b=db.nodes.find(n=>n.link==='b')
b.name='local name';b.delay={ms:27}
importNodes(db,[item('d')],'work')
const before=structuredClone(db)
assert.throws(()=>planFeed(db,'work','work',url,[]))
assert.deepEqual(db,before)
const changed=planFeed(db,'work','work',url,[item('b'),item('d'),item('e')])
assert.deepEqual([changed.removed,changed.added,changed.kept,changed.duplicates],[1,1,2,1])
Object.assign(db,changed.changes)
assert.deepEqual(db.nodes.filter(n=>n.group==='work').map(n=>n.link),['a','b','e','d'])
assert.equal(db.nodes[0].id,original.id)
assert.deepEqual(db.nodes.find(n=>n.link==='b'),b)
const offline=planFeed(db,'work','work',url+'2')
assert.equal(offline.changes.subscriptions[0].time,null)
assert.deepEqual(offline.changes.nodes,db.nodes)
console.log('Group and subscription merge tests passed')
