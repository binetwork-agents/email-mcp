import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StreamableHTTPClientTransport} from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import {emailServer, message, send, transportOptions} from './server.mjs';

const a = {tenantId: randomUUID(), login: 'user', password: 'private-test-value',
  host: 'smtp.example.org', port: 587, from: 'a@example.org', tls: 'starttls'};
const mail = {to:'test@example.com',subject:'Проверка',body:'Одна строка\nи вторая.'};
test('TLS, all DNS answers and pinned connection address',async () => {
  const valid = {address:'93.184.216.34',family:4};
  for (const address of ['127.0.0.1','169.254.169.254','10.1.1.1','192.168.10.1','::ffff:127.0.0.1','fc00::3','::1']) {
    await assert.rejects(transportOptions(a,async()=>[valid,{address}]), /address_denied/);
  }
  await assert.rejects(transportOptions({...a,port:8080},async()=>[valid]));
  const t = await transportOptions(a,async()=>[valid]);
  assert.equal(t.host,valid.address);
  assert.equal(t.tls.servername,a.host);
  assert.ok(t.tls.rejectUnauthorized && t.requireTLS && !t.secure && t.disableFileAccess && t.disableUrlAccess);
  assert.ok((await transportOptions({...a,port:465,tls:'tls'},async()=>[valid])).secure);
});
test('single recipient and text, no sender override or header injection',()=>{
  for (const extra of [{to:'a@b.com, c@d.com'},{subject:'hi\r\nBcc: other@example.org'},{from:a.from},{body:' '},{cc:a.from}])
    assert.equal(message.safeParse({...mail,...extra}).success,false);
});
test('negative and ambiguous SMTP responses do not leak credentials or trigger a resend',async()=>{
  for(const [code,status] of [['EAUTH','not_dispatched'],['EENVELOPE','not_dispatched'],['ECONNRESET','unknown']]){
    let count=0;
    const r=await send(a,mail,async()=>({sendMail(){count++;throw Object.assign(new Error(a.password),{code});},close(){}}));
    assert.equal(r.structuredContent.status,status);assert.equal(r.isError,true);
    assert.ok(!JSON.stringify(r).includes(a.password));assert.equal(count,1);
  }
});
test('authenticated MCP discovery, verification, reserved sender and concurrent isolated calls',async t=>{
  const token=randomUUID(), sent=[];
  const svc=emailServer({token,reservedFrom:a.from,reservedTenant:a.tenantId},async c=>({
    async verify(){}, close(){},async sendMail(m){
      sent.push({user:c.login,from:m.from,to:m.envelope.to,body:m.text});
      return {accepted:[m.to],response:'250 OK',messageId:'<test-id>'};
    }}));
  await new Promise(resolve=>svc.listen(0,'127.0.0.1',resolve));
  t.after(()=>svc.close());
  const base='http://127.0.0.1:'+svc.address().port;
  const headers=c=>({authorization:'Bearer '+token,'x-bn-smtp':Buffer.from(JSON.stringify(c)).toString('base64url')});
  const verify=h=>fetch(base+'/verify',{method:'POST',headers:h}).then(r=>r.status);
  assert.equal(await verify({}),401);
  assert.equal(await verify({...headers(a),origin:'https://example.org'}),401);
  assert.equal(await verify(headers({...a,tenantId:randomUUID(),from:a.from.toUpperCase()})),403);
  assert.equal(await verify(headers(a)),204);assert.equal(sent.length,0);
  const b={...a,login:'other',tenantId:randomUUID(),from:'b@example.org'};
  await Promise.all([a,b].map(async c=>{
    const client=new Client({name:'fixture',version:'1'});
    try {
      await client.connect(new StreamableHTTPClientTransport(new URL(base+'/mcp'),{requestInit:{headers:headers(c)}}));
      const {tools}=await client.listTools();
      assert.deepEqual(tools.map(x=>x.name),['send_email']);
      assert.deepEqual(Object.keys(tools[0].inputSchema.properties).sort(),['body','subject','to']);
      assert.ok(!JSON.stringify(tools).includes(c.password));
      const r=await client.callTool({name:'send_email',arguments:mail});
      assert.equal(r.structuredContent.status,'accepted');assert.equal(r.structuredContent.from,c.from);
      assert.ok(!JSON.stringify(r).includes(c.password));
    } finally {await client.close();}
  }));
  assert.deepEqual(sent.sort((x,y)=>x.from.localeCompare(y.from)),[a,b].map(c=>({user:c.login,from:c.from,to:[mail.to],body:mail.body})));
});
