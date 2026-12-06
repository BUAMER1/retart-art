import {customer} from './customer-session.js';
import {catalog} from './products.js';
const reply=(v,status=200)=>Response.json(v,{status,headers:{'Cache-Control':'no-store'}});
const prices={mug:65,case:85,plate:55,canvas:115,card:5};
function auth(c){return !!c.env.ADMIN_PASSWORD && c.request.headers.get('Authorization')==='Bearer '+c.env.ADMIN_PASSWORD;}
export async function onRequestPost(c){try{
if(c.request.headers.get('Origin')!==new URL(c.request.url).origin)return reply({error:'origin'},403);
if(Number(c.request.headers.get('Content-Length'))>6*1024*1024)return reply({error:'size'},413);
let form;
try{form=await c.request.formData();}catch{return reply({error:'invalid request format'},400);}
const challenge=form.get('turnstileToken');
if(!c.env.TURNSTILE_SECRET_KEY)return reply({error:'verification unavailable'},503);
if(typeof challenge!=='string'||!challenge||challenge.length>2048)return reply({error:'verification'},403);
try{
 const verification=await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({secret:c.env.TURNSTILE_SECRET_KEY,response:challenge}),signal:AbortSignal.timeout(10000)});
 if(!verification.ok)return reply({error:'verification unavailable'},503);
 const result=await verification.json();
 if(result.success!==true||result.hostname!==new URL(c.request.url).hostname||result.action!=='checkout')return reply({error:'verification'},403);
}catch{return reply({error:'verification unavailable'},503);}

let x;
try{x=JSON.parse(form.get('order'));}catch{return reply({error:'invalid order'},400);}
if(!x||typeof x!=='object'||Array.isArray(x))return reply({error:'invalid order'},400);
const file=form.get('receipt');
for(const k of ['customer_name','phone','city','address'])if(typeof x[k]!=='string'||!x[k].trim()||x[k].length>500)return reply({error:'invalid'},400);
if(!/^[\p{L}\p{M} ]+$/u.test(x.customer_name.trim())||!/[\p{L}]/u.test(x.customer_name)||! /^[\p{L}\p{M} ]+$/u.test(x.city.trim())||!/[\p{L}]/u.test(x.city)||!/^05[0-9]{8}$/.test(x.phone.trim()))return reply({error:'invalid customer details'},400);
if(!Array.isArray(x.products)||!x.products.length||x.products.length>100||!['jeddah','smsa','aramex'].includes(x.delivery))return reply({error:'invalid'},400);
if(!(file instanceof File)||!file.size||file.size>5*1024*1024||!['image/jpeg','image/png','application/pdf'].includes(file.type))return reply({error:'receipt'},400);
const bytes=new Uint8Array(await file.arrayBuffer());const sig=Array.from(bytes.slice(0,8)).map(v=>v.toString(16).padStart(2,'0')).join('');if(!({ 'image/jpeg':sig.startsWith('ffd8ff'),'image/png':sig==='89504e470d0a1a0a','application/pdf':sig.startsWith('255044462d')})[file.type])return reply({error:'receipt'},400);
const live=await catalog(c.env);let subtotal=x.gift===true?10:0;const products=[];for(const i of x.products){if(!i||typeof i!=='object'||typeof i.id!=='string'||!Number.isInteger(i.qty)||i.qty<1||i.qty>100)return reply({error:'item'},400);const product=live.find(p=>p.id===i.id&&!p.hidden);if(!product)return reply({error:'unavailable'},409);const sizes=product.sizes||[];const size=sizes.find(s=>s.name===i.sizeName);if(sizes.length&&!size)return reply({error:'size changed'},409);if(!sizes.length&&i.sizeName)return reply({error:'size changed'},409);const price=size?size.price:product.price;if(i.expectedPrice!==price)return reply({error:'price changed'},409);subtotal+=price*i.qty;products.push({name:product.name,id:i.id,qty:i.qty,color:String(i.color||'').slice(0,30),sizeIdx:size?sizes.indexOf(size):null,sizeName:size?.name||'',price});}
const token=crypto.randomUUID()+crypto.randomUUID(), hash=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(token)))).map(v=>v.toString(16).padStart(2,'0')).join('');
const order='RT-'+crypto.randomUUID().slice(0,8).toUpperCase(), key='receipts/'+crypto.randomUUID(), shipping=28;
const account=await customer(c);
await c.env.RECEIPTS.put(key,bytes,{httpMetadata:{contentType:file.type}});
try{await c.env.DB.prepare('INSERT INTO orders (order_number,customer_name,phone,city,address,products,subtotal,shipping,total,notes,tracking_hash,receipt_key,customer_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)').bind(order,x.customer_name,x.phone,x.city,x.address,JSON.stringify({items:products,gift:x.gift===true,delivery:x.delivery}),subtotal,shipping,subtotal+shipping,String(x.notes||'').slice(0,2000),hash,key,account?.id??null).run();}catch(e){await c.env.RECEIPTS.delete(key);throw e;}
if(c.env.DISCORD_WEBHOOK_URL)c.waitUntil((async()=>{try{const names={mug:'كوب مرسوم',case:'كفر جوال',plate:'صحن مرسوم',canvas:'لوحة فنية',card:'بطاقة'};const carriers={jeddah:'مندوب محلي',smsa:'SMSA',aramex:'Aramex'};const nl=String.fromCharCode(10);const items=products.map(p=>(p.name||names[p.id])+(p.sizeName?' ('+p.sizeName+')':'')+' × '+p.qty+' — '+(p.price*p.qty).toFixed(2)+' SAR').join(nl);const r=await fetch(c.env.DISCORD_WEBHOOK_URL.trim(),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:'RETART Orders',embeds:[{color:0x14236B,author:{name:'R E T A R T | ORDER MANAGEMENT'},title:'تم استلام طلب جديد',url:'https://retart-art.pages.dev/admin.html',description:'New Order Received'+nl+'━━━━━━━━━━━━━━━━━━',fields:[{name:'رقم الطلب | ORDER ID',value:order},{name:'المنتجات | PRODUCTS',value:items.slice(0,1024)},{name:'الكمية',value:String(products.reduce((s,p)=>s+p.qty,0)),inline:true},{name:'شركة الشحن',value:carriers[x.delivery],inline:true},{name:'مدة التجهيز',value:'3 - 7 أيام',inline:true},{name:'قيمة المنتجات',value:(subtotal-(x.gift===true?10:0)).toFixed(2)+' SAR',inline:true},{name:'التغليف الإضافي',value:(x.gift===true?'10.00':'0.00')+' SAR',inline:true},{name:'رسوم الشحن',value:shipping.toFixed(2)+' SAR',inline:true},{name:'إجمالي الطلب | TOTAL',value:'**'+(subtotal+shipping).toFixed(2)+' SAR**'},{name:'حالة الدفع | PAYMENT',value:'🟡 بانتظار مراجعة التحويل البنكي'},{name:'وقت الطلب | KSA',value:new Date().toLocaleString('en-GB',{timeZone:'Asia/Riyadh'})},{name:'إدارة الطلب',value:'[فتح لوحة الإدارة](https://retart-art.pages.dev/admin.html)'}],footer:{text:'RETART - Art in every detail.'},timestamp:new Date().toISOString()}],allowed_mentions:{parse:[]}}),signal:AbortSignal.timeout(15000)});console.log('Discord status:',r.status);}catch(e){console.error('Discord connection error',e.name);}})());
return reply({ok:true,order_number:order,token,total:subtotal+shipping},201);
}catch{return reply({error:'save failed'},500);}}
export async function onRequestGet(c){if(!auth(c))return reply({error:'unauthorized'},401);const {results}=await c.env.DB.prepare('SELECT id,order_number,customer_name,phone,city,address,products,subtotal,shipping,total,notes,payment_status,order_status,created_at,receipt_key IS NOT NULL AS has_receipt FROM orders ORDER BY id DESC LIMIT 500').all();return reply(results);}
export async function onRequestPatch(c){if(!auth(c))return reply({error:'unauthorized'},401);if(c.request.headers.get('Origin')!==new URL(c.request.url).origin)return reply({error:'origin'},403);const x=await c.request.json();if(!Number.isInteger(x.id)||!['new','processing','shipped','completed','cancelled'].includes(x.order_status)||!['pending','paid','rejected'].includes(x.payment_status))return reply({error:'invalid'},400);await c.env.DB.prepare('UPDATE orders SET order_status=?, payment_status=? WHERE id=?').bind(x.order_status,x.payment_status,x.id).run();return reply({ok:true});}

export async function onRequestDelete(c){if(!auth(c))return reply({error:'unauthorized'},401);if(c.request.headers.get('Origin')!==new URL(c.request.url).origin)return reply({error:'origin'},403);try{const x=await c.request.json();if(!Number.isInteger(x.id))return reply({error:'invalid'},400);const old=await c.env.DB.prepare("SELECT receipt_key FROM orders WHERE id=? AND payment_status!='paid'").bind(x.id).first();const r=await c.env.DB.prepare("DELETE FROM orders WHERE id=? AND payment_status!='paid'").bind(x.id).run();if(r.meta.changes&&old?.receipt_key)await c.env.RECEIPTS.delete(old.receipt_key);return r.meta.changes?reply({ok:true}):reply({error:'not deleted'},409);}catch{return reply({error:'delete failed'},500);}}
