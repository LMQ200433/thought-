import {getStore} from '@netlify/blobs'
import {createHash,randomBytes,createCipheriv,createDecipheriv,timingSafeEqual} from 'node:crypto'
const digest=s=>createHash('sha256').update(s).digest()
const reply=(data,status=200)=>Response.json(data,{status,headers:{'Cache-Control':'no-store'}})
export default async function handler(req){
 if(req.method!=='POST'||!req.headers.get('content-type')?.startsWith('application/json')||req.headers.get('sec-fetch-site')==='cross-site')return reply({},403)
 const secret=process.env.MAIL_SECRET
 if(!secret||secret.length<32)return reply({error:'请先配置 MAIL_SECRET'},503)
 const key=digest('key:'+secret)
 const store=getStore({name:'snow2026',consistency:'strong'})
 const raw=await req.text()
 if(raw.length>8000)return reply({},413)
 let b
 try{b=JSON.parse(raw)}catch{return reply({},400)}
 if(!b)return reply({},400)
 if(b.action==='read'){
 if(typeof b.token!=='string'||!timingSafeEqual(digest(b.token),digest(secret)))return reply({error:'收信链接无效'},403)
 const left=Math.max(0,Date.parse('2026-12-25T00:00:00+08:00')-Date.now())
 const {blobs}=await store.list({prefix:'letters/'})
 const list=blobs.map(x=>x.key).sort()
 const start=typeof b.cursor==='string'?list.indexOf(b.cursor)+1:0
 const letters=await Promise.all(list.slice(start,start+20).map(async(k,i)=>{
 const {cover,seal,paper,data}=await store.get(k,{type:'json'})
 const meta={id:k,cover,seal,paper}
 if(left)return meta
 const bytes=Buffer.from(data,'base64')
 const d=createDecipheriv('aes-256-gcm',key,bytes.subarray(0,12))
 d.setAuthTag(bytes.subarray(12,28))
 return {...meta,...JSON.parse(Buffer.concat([d.update(bytes.subarray(28)),d.final()]).toString())}
 }))
 return reply({letters,left})
 }
 const {requestId,title,msg,name,cover,seal,paper}=b
 if(typeof requestId!=='string'||!/^[0-9a-f]{32}$/.test(requestId)||![title,msg,name].every(v=>typeof v==='string')||!title.trim()||!msg.trim()||title.length>36||msg.length>500||name.length>24||![cover,seal,paper].every((v,i)=>Number.isInteger(v)&&v>=0&&v<(i===2?3:4)))return reply({},400)
 const iv=randomBytes(12), c=createCipheriv('aes-256-gcm',key,iv)
 const cipher=Buffer.concat([c.update(JSON.stringify({title,msg,name})),c.final()])
 const data=Buffer.concat([iv,c.getAuthTag(),cipher]).toString('base64')
 await store.setJSON('letters/'+requestId,{cover,seal,paper,data},{onlyIfNew:true})
 return reply({ok:true})
}
