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
    const response=await fetch(base+'/api/conformance',{signal:AbortSignal.timeout(15000)});
    return response.json();
}
async function run(){
    const [mode,runner,bus]=process.argv.slice(2);
    if(mode==='full')assert(['rust','reference','both'].includes(runner)&&bus==='both');
    const job=new URLSearchParams({mode,runner,bus});
    const url=base+'/api/conformance?'+job;
    const previous=await get();
    assert(['idle','passed','failed'].includes(previous.state),previous.state);
    async function verifyInventory(){
        if(!fs.existsSync('/run/mock-store'))return;
        const list=await fetch(base+'/api/credentials').then(r=>r.json());
        const status=await fetch(base+'/api/status').then(r=>r.json());
        assert.equal(list.total,3);assert.equal(list.disabled,1);
        assert.equal(status.authenticator.pin_set,true);
    }
    await verifyInventory();
    const before=snapshot();
    assert.equal((await fetch(url,{method:'POST'})).status,400);
    const start=await fetch(url,{method:'POST',headers:{Origin:base,'X-FIDOnt-Test':'start'}});
    assert.equal(start.status,202);
    const accepted=await start.json();
    assert(accepted.session&&accepted.session!==previous.session);
    let progress=false;
    for(let i=0;i<1200;i++){
        await delay(2000);
        let data;
        try{data=await get()}catch{continue}
        assert.equal(data.session,accepted.session);
        if(data.state==='running'){
            if(data.rows?.length)progress=true;
            continue;
        }
        console.log(data.state,data.phase,data.rows?.length,'rows');
        assert.deepEqual(before,snapshot());
        await verifyInventory();
        if(mode==='full'){
            const names=runner==='both'?['rust','reference']:[runner];
            assert.equal(data.rows.length,626*names.length);
            for(const name of names){
            const selected=data.rows.filter(r=>r.runner===name);
            assert.equal(selected.length,626);
            assert.equal(data.audits[name].length,53);
            const ids=selected.slice(0,618).map(r=>r.id);
            assert.equal(ids.length,618);
            assert.equal(crypto.createHash('sha256').update(ids.join('\n')).digest('hex'),
                JSON.parse(fs.readFileSync('expectations.json')).inventory);
            assert.deepEqual(selected.filter(r=>r.id.startsWith('CredentialManagement-UpdateAndDelete '))
                .slice(-2).map(r=>[r.id.split(' ').pop(),r.status]),[['F-3','passed'],['F-4','passed']]);
            // These ARKG cases must execute, even if the suite permits optional skips.
            for(const id of ['previewSign #4 P-4','previewSign #18 F-11',
                'previewSign7 #4 P-4','previewSign7 #13 P-13']){
                assert.equal(selected.find(row=>row.id===id)?.status,'passed',id);
            }
            assert.equal(selected.filter(r=>r.reason==='BLE unavailable').length,10);
            }
            assert(data.rows.every(r=>['passed','skipped','failed'].includes(r.status)));
            assert.deepEqual(data.hooks,[]);
        }
        assert.equal(data.state,'passed');
        assert.notEqual(data.session,previous.session);
        assert.equal(data.restored,true);
        assert.equal(data.cleanup,true);
        assert.equal(data.fixture,'passed');
        assert.equal(data.mode,mode);
        assert.equal(data.runner,runner);
        assert.equal(data.bus,bus);
        assert(progress&&data.rows.length>0&&data.rows.every(r=>r.status==='passed'||(mode==='full'&&r.status==='skipped')));
        if(bus!=='both')assert(data.rows.every(r=>r.id.includes('.'+bus)&&!r.id.includes(bus==='hid'?'ccid':'hid')));
        if(runner!=='both')assert(data.rows.every(r=>r.runner===runner));
        fs.writeFileSync('/root/'+mode+'-'+runner+'-'+bus+'.json',JSON.stringify(data));
        return;
    }
    throw Error('dashboard run timed out');
}
run().catch(e=>{console.error(e);process.exitCode=1});
