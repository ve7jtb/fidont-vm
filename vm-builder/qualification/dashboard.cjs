'use strict';
// Expose only test names and outcomes during maintenance. No dashboard actions.
const fs=require('node:fs');
const assert=require('node:assert/strict');
const dir='/run/fidont-qualification/';
const saved='/run/fidont-dashboard-restore';
const read=p=>{try{return fs.readFileSync(p,'utf8').trim()}catch{return ''}};
const [mode,runner,bus,requested]=read('/run/fidont-dashboard-job').split(' ');
const build=require('./build.json');
const names=runner==='both'?['rust','reference']:[runner];
function cases(bus,mode){
    const buses=bus==='both'?['hid','ccid']:[bus];
    const list=buses.map(x=>'info.'+x);
    if(mode==='regression') for(const n of [-7,-59,-60]) for(const b of buses)
        list.push([bus==='both'?'cross':'same',b,bus==='both'?(b==='hid'?'ccid':'hid'):b,n].join('.'));
    return list;
}
const rules=require('./expectations.json');
function validate(r,group,expected,session){
    const original=group==='original', life=group.endsWith('-life'), rust=group==='rust';
    const platform=rust?{arm64:'aarch64',amd64:'x86_64'}:{arm64:'arm64',amd64:'x64'};
    assert(session && r.session===session && r.ok===true);
    assert.equal(r.runner,rust?'rust':'reference');
    assert.equal(r.mode,original?'original':life?'lifecycle':mode);
    assert(platform[build.arch] && r.platform===platform[build.arch]);
    assert.equal(r.source,rust?build.source_sha256:build.reference);
    assert(Array.isArray(r.elapsed_ms)&&r.elapsed_ms.length===(original?7:life?1:expected.length)
        &&r.elapsed_ms.every(t=>Number.isSafeInteger(t)&&t>=0));
    if(original){
        assert.deepEqual(r.groups,rules.groups.map((name,i)=>({name,results:i?['P-1']:['P-1','P-2','P-3']})));
    }else if(life){
        assert.equal(r.target,group.slice(0,-5));
        assert.deepEqual(r.cases,['resident.pin.management.reset']);
        assert.deepEqual(r.snapshots.map(s=>s.label),rules.labels);
        for(const s of r.snapshots){
            assert.equal(s.clientPin,['pin-set','pin-changed','deleted'].includes(s.label));
            assert.equal(s.filtered,s.label==='filtered');
            assert(Number.isSafeInteger(s.capacity)&&s.capacity>=0);
        }
    }else{
        assert.deepEqual(r.cases,expected);
        if(!rust){
            const ids=list=>list.map(n=>'P-'+n);
            assert.deepEqual(r.metadata,{passed:rules.passed.length,ids:ids(rules.passed),pending:ids(rules.pending),failed:[]});
        }
    }
}
function summary(final,restored){
    const session=requested;
    const data={session,runner,bus,mode,arch:build.arch,source:build.source_sha256,reference:build.reference,
        vm:build.fidont_commit,opensk:build.opensk_commit,referenceHash:build.files['reference.cjs'],
        nativeHash:build.files['fidont-test'],development:build.source_dirty||build.reference_dirty,
        sharedDriver:'Node coordinates lifecycle restarts, discovery and metadata comparisons',
        started:Number(read(saved+'.started'))*1000,
        state:'running',phase:'Preparing simulated USB',rows:[]};
    const cancelled=read(saved+'.cancel')===session;
    if(final){
        data.state='failed';
        data.completed=new Date().toISOString();
        data.restored=restored;
        data.phase=restored?'Test run interrupted':'Check VM service and USB status';
    }
    if(!session||read(saved+'.session')!==session||read(dir+'session')!==session) {
        if(final)data.phase='Preflight failed. Check the VM configuration, test files and USB mode.';
        return data;
    }
    const phase=read(dir+'phase');
    if(!final) data.phase=phase||data.phase;
    const events=(read('/run/fidont-test/events')||read(dir+'events')).split('\n');
    const expected=cases(bus,mode);
    const current=read('/run/fidont-test/current')||read(dir+'current');
    data.elapsed=Math.max(0,Math.floor((Date.now()-data.started)/1000));
    if(!final&&cancelled)data.phase='Cancelling and restoring USB';
    let complete=true;
    for(const name of names){
        const groups=[name];
        if(mode==='regression'&&bus==='both'){
            groups.push(name+'-life');
            if(name==='reference') groups.push('original');
        }
        for(const group of groups){
            let r;
            try{ r=JSON.parse(read(dir+group+'.json')); }catch{}
            if(r?.session!==session) r=null;
            const pass=r?.ok===true;
            const main=group===name;
            const ids=main?expected:group==='original'?['Original CTAP cases']:['Credential lifecycle'];
            let valid=false;
            try{validate(r,group,expected,session);valid=true}catch{}
            if(!valid) complete=false;
            for(const [i,id] of ids.entries()){
                const event=main&&events.find(x=>x.startsWith(name+' '+id+' '));
                const ms=event?Number(event.split(' ')[2]):r?.elapsed_ms?.[i];
                const active=phase===group&&(main?current===name+' '+id:true);
                let status='pending';
                if(valid||(!pass&&event&&!final))status='passed';
                else if(final){
                    if(event&&!r)status='passed';
                    else if(active&&!cancelled)status='failed';
                    else status='skipped';
                }else if(active)status='running';
                if(active&&!final&&!event&&!cancelled)data.phase=name+' · '+id;
                data.rows.push({runner:name,id,status,ms:group==='original'?undefined:ms});
            }
            if(valid&&group==="reference") data.metadata=r.metadata;
            if(valid&&group==="original") data.groups=r.groups;
        }
    }
    if(final){
        data.fixture=read(dir+'status')==='passed'&&complete?'passed':'failed';
        data.cleanup=read(dir+'cleanup.log')===rules.cleanup.join('\n')&&/^disconnect=\d+\nunexpected=0$/.test(read(dir+'usb.log'));
        data.usb=read(dir+'usb.log').match(/^unexpected=(\d+)$/m)?.[1]??'unknown';
        data.diagnostics=read(dir+'failure.txt').split('\n').filter(v=>/^(exit|daemon_errors)=\d+$/.test(v));
        if(cancelled&&restored){data.state='cancelled';data.phase='Cancelled · USB and original store verified';return data}
    }
    if(final&&restored){
        if(process.env.SERVICE_RESULT==='success'&&data.fixture==='passed'&&data.cleanup){
            data.state='passed';
            data.phase='USB restored · Original store verified';
        } else data.phase='Failed during '+(phase||'setup')+' · Original store verified';
    }
    return data;
}
async function check(){
    const status=await fetch('http://127.0.0.1:8080/api/status',{signal:AbortSignal.timeout(15000)}).then(r=>r.json());
    assert.equal(status.waiting_for_up,false);
    assert.equal(status.usb_mode,'virtualhere');
    assert.equal(status.usb_profile,'composite');
    assert(status.hid_connected&&status.ccid_connected);
    assert(status.usb_udc && status.usb_udc!=='none');
    // The asynchronous status sampler may time out under TCG. Always verify
    // VirtualHere, the bound controller and both interfaces synchronously.
    require('node:child_process').execFileSync('./gadget.sh',['verify-mode','virtualhere','composite'],{timeout:15000});
    assert.equal(status.build.source_sha256,build.source_sha256);
    const pid=require('node:child_process').execFileSync('systemctl',['show','-p','MainPID','--value','fidont-pi'],{encoding:'utf8'}).trim();
    assert.equal(fs.readlinkSync('/proc/'+pid+'/exe'),'/usr/local/bin/fidont-pi');
    assert.equal(require('node:crypto').createHash('sha256').update(fs.readFileSync('/proc/'+pid+'/exe')).digest('hex'),build.files['fidont-pi']);
}
async function main(){
    switch(process.argv[2]){
    case 'check':
        for(let attempt=0;attempt<3;attempt++){
            try{return await check()}catch(error){
                if(error.name!=='TimeoutError'||attempt===2)throw error;
                await new Promise(resolve=>setTimeout(resolve,500));
            }
        }
        break;
    case 'health':
        for(let i=0;i<60;i++){
            try{return await check()}catch(e){if(i===59)throw e}
            await new Promise(resolve=>setTimeout(resolve,1000));
        }
        break;
    case 'serve':
        require('node:http').createServer((req,res)=>{
            res.setHeader('Cache-Control','no-store');
            res.setHeader('Connection','close');
            if(req.method==='POST'&&req.url==='/api/conformance/cancel'&&
               req.headers.origin==='http://'+req.headers.host&&req.headers['x-fidont-test']==='cancel'&&
               req.headers['x-fidont-session']===requested){
                fs.writeFileSync(saved+'.cancel',requested);
                res.writeHead(202);res.end();
                require('node:child_process').execFile('/usr/bin/systemctl',['stop','--no-block','fidont-dashboard-tests.service']);
            }else if(req.method==='GET'&&req.url==='/api/conformance'){
                res.setHeader('Content-Type','application/json');
                res.end(JSON.stringify(summary(false)));
            }else if(req.method==='GET'&&req.url==='/'){
                res.setHeader('Content-Type','text/html; charset=utf-8');
                res.end('<meta http-equiv="refresh" content="3"><p>Conformance tests running. The dashboard will return automatically.</p>');
            }else{res.writeHead(503);res.end()}
        }).listen(8080,'0.0.0.0',()=>fs.writeFileSync(saved+'.ready',''));
        break;
    case 'finish':{
        const file='/run/fidont-dashboard-result';
        fs.writeFileSync(file+'.tmp',JSON.stringify(summary(true,process.argv[3]==='1')));
        fs.renameSync(file+'.tmp',file);
        break;
    }
    default:throw Error('Invalid dashboard command');
    }
}
if(require.main===module) main().catch(e=>{console.error(e);process.exitCode=1});
module.exports={cases,summary};
