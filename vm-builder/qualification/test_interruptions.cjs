// Destructive interruption drills are confined to a disposable test overlay.
'use strict';
const fs=require('node:fs');
const assert=require('node:assert/strict');
const crypto=require('node:crypto');
const {execFileSync,spawn}=require('node:child_process');
const origin='http://127.0.0.1:8080';
const url=origin+'/api/conformance';
const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
const digest=()=>['/etc/default/fidont-pi','/var/lib/fidont/store.bin','/var/lib/fidont/scp_keys.bin'].map(
  p=>crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex'));
async function drill(kind){
    assert(fs.existsSync('/run/dashboard-disposable-overlay'));
    assert(fs.statSync('/run/mock-store').ino===fs.statSync('/var/lib/fidont').ino);
    const session=crypto.randomUUID(),before=digest();
    const post=(action,id=session)=>fetch(url+(action==='start'?'?mode=regression&runner=rust&bus=both':'/cancel'),{
        method:'POST',signal:AbortSignal.timeout(15000),
        headers:{origin,'X-FIDOnt-Session':id,'X-FIDOnt-Test':action}
    });
    let lock;
    if(kind==='busy'){
        lock=spawn('flock',['-n','/run/fidont-install.lock','bash','-c','echo ready;read line']);
        await new Promise(resolve=>lock.stdout.once('data',resolve));
    }
    try{
        const start=await post('start');
        assert.equal(start.status,202);
        assert.equal((await start.json()).session,session);
        let interrupted=false;
        for(let i=0;i<300;i++){
            await pause(1000);
            let data;
            try{data=await fetch(url,{signal:AbortSignal.timeout(5000)}).then(r=>r.json())}catch{continue}
            assert.equal(data.session,session);
            if(data.state==='running'){
                if(!interrupted&&data.rows&&fs.existsSync('/run/fidont-test/dashboard-owner')){
                    assert(kind!=='busy');
                    assert.notEqual((await post('cancel',crypto.randomUUID())).status,202);
                    if(kind==='cancel')assert.equal((await post('cancel')).status,202);
                    else execFileSync('systemctl',['kill','--kill-whom=main','--signal=SIGKILL','fidont-dashboard-tests.service']);
                    interrupted=true;
                }
                continue;
            }
            assert.equal(data.state,kind==='cancel'?'cancelled':'failed');
            if(kind!=='busy')assert(interrupted&&data.restored);
            assert(!fs.existsSync('/run/fidont-test'));
            assert.deepEqual(digest(),before);
            execFileSync('./gadget.sh',['verify-mode','virtualhere','composite']);
            console.log(kind,'passed',data.state);
            return;
        }
        throw Error('recovery timeout');
    }finally{lock?.stdin.end('done\n')}
}
(async()=>{for(const kind of ['busy','cancel','kill']){await drill(kind);await pause(2000)}})().catch(e=>{console.error(e);process.exitCode=1});
