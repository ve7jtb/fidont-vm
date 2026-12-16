// Run as root only in a disposable dashboard VM with no attached USB devices.
'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const crypto=require('node:crypto');
const base='http://127.0.0.1:8080';
const delay=ms=>new Promise(r=>setTimeout(r,ms));
const snapshot=()=>['/etc/default/fidont-pi','/var/lib/fidont/store.bin','/var/lib/fidont/scp_keys.bin'].map(
    p=>crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex'));
async function get(){
    const response=await fetch(base+'/api/conformance',{signal:AbortSignal.timeout(5000)});
    return response.json();
}
async function run(){
    const [mode,runner,bus]=process.argv.slice(2);
    const job=new URLSearchParams({mode,runner,bus});
    const url=base+'/api/conformance?'+job;
    const previous=await get();
    assert(['idle','passed','failed'].includes(previous.state),previous.state);
    const before=snapshot();
    assert.equal((await fetch(url,{method:'POST'})).status,400);
    const start=await fetch(url,{method:'POST',headers:{Origin:base,'X-FIDOnt-Test':'start'}});
    assert.equal(start.status,202);
    let progress=false;
    for(let i=0;i<1200;i++){
        await delay(2000);
        let data;
        try{data=await get()}catch{continue}
        if(data.state==='running'){
            if(data.rows)progress=true;
            continue;
        }
        console.log(data.state,data.phase,data.rows?.length,'rows');
        assert.deepEqual(before,snapshot());
        assert.equal(data.state,'passed');
        assert.notEqual(data.session,previous.session);
        assert.equal(data.restored,true);
        assert.equal(data.mode,mode);
        assert.equal(data.runner,runner);
        assert.equal(data.bus,bus);
        assert(progress&&data.rows.length>0&&data.rows.every(r=>r.status==='passed'));
        if(bus!=='both')assert(data.rows.every(r=>r.id.includes('.'+bus)&&!r.id.includes(bus==='hid'?'ccid':'hid')));
        if(runner!=='both')assert(data.rows.every(r=>r.runner===runner));
        fs.writeFileSync('/root/'+mode+'-'+runner+'-'+bus+'.json',JSON.stringify(data));
        return;
    }
    throw Error('dashboard run timed out');
}
run().catch(e=>{console.error(e);process.exitCode=1});
