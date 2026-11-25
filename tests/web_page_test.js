'use strict';
// Execute the exact script served by QEMU with a minimal browser-like DOM.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const html = fs.readFileSync(0, 'utf8');
const script = html.match(/<script>([\s\S]*?)<\/script>/)?.[1];
assert.ok(script, 'management script missing');
class Element {
  constructor(tag) { this.tag=tag; this.children=[]; this.textContent=''; this.value=''; this.name=''; }
  append(...children) { this.children.push(...children); }
}
const form = new Element('form'), display = new Element('pre');
const config = {sta_ssid:'home',ap_ssid:'AP',address:'example.test',port:443,transport:'ws',path:'/ws',host:'example.test',sta_password_set:true,ap_password_set:true,uuid_set:true};
let status = {sta_connected:false,forwarded_connections:0,dns_resolver:'8.8.8.8',dns_resolver_valid:true}, posted, timer, alertText;
const context = {
  // Browsers already define window.status, so an element with id=status does
  // not reliably provide the global identifier the old page depended on.
  status:'browser status string',
  document:{getElementById:id=>({f:form,status:display,opensta:{checked:false}})[id],createElement:tag=>new Element(tag)},
  fetch:async (url,options={})=>{
    if (url==='/api/config' && options.method==='POST') { posted=JSON.parse(options.body); return {ok:true,text:async()=> 'Saved; restarting'}; }
    if (url==='/api/config') return {ok:true,json:async()=>config};
    if (url==='/api/status') return {ok:true,json:async()=>status};
    throw Error('unexpected URL');
  },
  setTimeout:(fn,delay)=>{assert.equal(delay,3000);timer=fn;},
  FormData:class { constructor(el) { this.entries=el.children.map(label=>label.children[0]).map(input=>[input.name,String(input.value)]); } [Symbol.iterator](){return this.entries[Symbol.iterator]();} },
  alert:text=>{alertText=text;},
};
(async()=>{
  await vm.runInNewContext(script,context,{timeout:1000});
  assert.equal(form.children.length,10);
  assert.equal(form.children[1].children[0].type,'password');
  assert.deepEqual(JSON.parse(display.textContent),status);
  status={sta_connected:true,forwarded_connections:7};
  assert.equal(typeof timer,'function');await timer();
  assert.deepEqual(JSON.parse(display.textContent),status);
  await context.save();assert.deepEqual(posted,Object.fromEntries(Object.entries(config).filter(([k])=>!k.endsWith('_set'))));assert.equal(alertText,'Saved; restarting');
  process.stdout.write('PASS: management page renders, refreshes status and posts config\n');
})().catch(e=>{console.error(e);process.exitCode=1;});
