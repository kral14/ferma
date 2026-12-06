const { test } = require('node:test');
const assert = require('node:assert/strict');
const { once } = require('node:events');
const { spawn } = require('node:child_process');
const { randomUUID } = require('node:crypto');
const WebSocket = require('ws');

// Run against a disposable PostgreSQL instance supplied by the caller.
test('a new login preserves committed progress and fences the previous device',
  { skip: !process.env.FARM_TEST_DATABASE_URL, timeout: 20000 }, async t => {
    const server = spawn(process.execPath, ['server.js'], { cwd: __dirname, env: {
      ...process.env, DATABASE_URL: process.env.FARM_TEST_DATABASE_URL, PORT: '25433',
      AUTH_SECRET: randomUUID()
    } });
    t.after(() => server.kill());
    const base = 'http://127.0.0.1:25433';
    for (let i = 0; i < 60; i++) {
      if (await fetch(base+'/api/health').then(r => r.ok).catch(() => false)) break;
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    const credentials = { username: randomUUID().slice(0,20), password: randomUUID() };
    const post = (path,body,token='') => fetch(base+path, {method:'POST',
      headers:{'content-type':'application/json', authorization:'Bearer '+token},body:JSON.stringify(body)});
    const first = await (await post('/api/auth/register',credentials)).json();
    async function connect(token) {
      const ws = new WebSocket(base.replace('http','ws')+'/api/farm/socket');
      t.after(() => ws.terminate());
      await once(ws,'open');
      const ready = once(ws,'message');
      ws.send(JSON.stringify({token}));
      assert.equal(JSON.parse((await ready)[0]).type,'ready');
      return ws;
    }
    async function save(ws,seq,coins) {
      const ack = once(ws,'message');
      ws.send(JSON.stringify({seq,stateJson:JSON.stringify({coins})}));
      assert.deepEqual(JSON.parse((await ack)[0]), {type:'ack',seq});
    }
    const old = await connect(first.token);
    await save(old,1,15);
    await save(old,2,37);
    await save(old,1,15);
    const kicked = once(old,'close');
    const second = await (await post('/api/auth/login',credentials)).json();
    assert.equal((await kicked)[0],4001);
    assert.equal(JSON.parse(second.stateJson).coins,37);
    assert.equal((await post('/api/farm/save',{stateJson:'{"coins":0}'},first.token)).status,401);
    await save(await connect(second.token),1,42);
    const me = await fetch(base+'/api/auth/me',{headers:{authorization:'Bearer '+second.token}});
    assert.equal(JSON.parse((await me.json()).stateJson).coins,42);
  });
