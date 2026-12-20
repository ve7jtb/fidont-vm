'use strict';
// Expose only structured diagnostics and test outcomes during maintenance.
const fs=require('node:fs');
const assert=require('node:assert/strict');
const dir='/run/fidont-qualification/';
const saved='/run/fidont-dashboard-restore';
const read=p=>{try{return fs.readFileSync(p,'utf8').trim()}catch{return ''}};
const [mode,runner,bus,requested,profile='factory']=read('/run/fidont-dashboard-job').split(' ');
const build=require('./build.json');
const names=runner==='both'?['rust','reference']:[runner];
function cases(bus,mode,config={}){
    const buses=bus==='both'?['hid','ccid']:[bus];
    const list=buses.map(x=>'info.'+x);
    const disabled=config.credential||[];
    if(mode==='regression') for(const n of new Set([-7,-59,-60,...disabled])) for(const b of buses){
        const kind=disabled.includes(n)?'reject':config.alwaysUv?'uv-required':bus==='both'?'cross':'same';
        list.push([kind,b,bus==='both'?(b==='hid'?'ccid':'hid'):b,n].join('.'));
    }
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
function consoleLines(session){
    if(!session || read(saved+'.session')!==session || read(dir+'session')!==session)return [];
    // Ignore partial writes and never forward arbitrary stderr or runner output.
    let raw;
    try{raw=fs.readFileSync(dir+'console','utf8')}catch{return []}
    const [owner,...records]=raw.slice(0,raw.lastIndexOf('\n')+1).split('\n');
    if(owner!==session)return [];
    return records.slice(0,8192).map(formatEvent).filter(Boolean);
}
function formatEvent(record){
    const neg=/^(\d\d:\d\d:\d\d\.\d{3}Z) runner (rust|reference) (hid|ccid) (raw|versions|aaguid) (baseline|injected|automatic|repeat|repeated|clear|restart|blocked)$/.exec(record);
    if(neg)return neg[1]+' [negative] '+neg.slice(2).join(' · ');
    const daemon={ready:'Authenticator ready',presence:'User presence auto-approved',declined:'Presence declined',
        cancelled:'Presence cancelled','hid-error':'HID send error',reconnected:'USB reconnected'};
    const m=/^(\d\d:\d\d:\d\d\.\d{3}Z) daemon (ready|presence|declined|cancelled|hid-error|reconnected)$/.exec(record);
    if(m)return m[1]+' [daemon] '+daemon[m[2]];
    const phase=/^(\d\d:\d\d:\d\d\.\d{3}Z) runner (rust|reference|rust-life|reference-life|original|full|fixture) (started|passed|failed)$/.exec(record);
    if(phase){
        const labels={rust:'Rust',reference:'ECMAScript','rust-life':'Rust lifecycle',
            'reference-life':'ECMAScript lifecycle',original:'Original CTAP cases',full:'Full authenticator suite',fixture:'Fixture'};
        return phase[1]+' [runner] '+labels[phase[2]]+' '+phase[3];
    }
    const usb=/^(\d\d:\d\d:\d\d\.\d{3}Z) (HID|CCID) (tx|rx) (1|2|4|6|7|8|9|10|11|12|13|65) (\d{1,6})(?: (\d{1,6}) (\d{1,7}))?$/.exec(record);
    if(!usb)return null;
    const [,time,bus,dir,cmd,value,size,elapsed]=usb;
    const name={1:'MakeCredential',2:'GetAssertion',4:'GetInfo',6:'ClientPIN',7:'Reset',8:'GetNextAssertion',9:'BioEnrollmentPreview',10:'CredentialManagement',11:'Selection',12:'LargeBlobs',13:'AuthenticatorConfig',65:'BioEnrollment'}[cmd];
    const prefix=time+' ['+bus+'] '+name+' ';
    if(dir==='tx')return size?null:prefix+'request · '+Number(value)+' B';
    if(!size||Number(value)>256)return null;
    const status=Number(value)===256?'empty reply':(Number(value)?'CTAP error ':'OK ')+'0x'+Number(value).toString(16).padStart(2,'0');
    return prefix+'response · '+status+' · '+Number(size)+' B · '+Number(elapsed)+' ms';
}
function verifyMatrix(policy,rows,algs){
    const enabled=algs.filter(alg=>!policy.credential.includes(alg));
    if(!enabled.length||!Array.isArray(rows)||rows.length!==16*enabled.length)return false;
    let i=0;
    for(const bus of ['hid','ccid'])for(const alg of enabled)
    for(const enterprise of [false,true])for(const preference of ['default','packed','none','mtc']){
        const x=rows[i++];
        const expected=enterprise&&!policy.ep?'disabled':policy.alwaysUv?'uv-required':
            preference==='none'&&enterprise?'mtc':preference!=='default'?preference:
            enterprise?policy.enterprise:[-48,-49,-50,-56,-57,-59,-60].includes(alg)?policy.pq:'packed';
        if(!x||x.bus!==bus||x.alg!==alg||x.enterprise!==enterprise||x.preference!==preference||
           x.expected!==expected||x.actual!==expected||x.verified!==true||
           x.ep!==(enterprise&&['packed','mtc'].includes(expected)))return false;
    }
    return true;
}
function auditGroups(data,r,ids){
    if(profile==='current'){
        const algs=require('./metadata.json').authenticatorGetInfo.algorithms.map(a=>a.alg);
        if(!verifyMatrix(data.configuration,r.attestation,algs))return false;
        const reset=r.resetPolicy,c=data.configuration;
        if(!reset||reset.minimum!==c.resetMinimum||reset.raised!==Math.min(63,c.resetMinimum+1)||
            reset.enterprise!==(c.factory==='enterprise')||reset.alwaysUv!==c.resetUv)return false;
        data.attestationChecks=r.attestation.length;
    }
    // IDs are already bound to the pinned inventory by fullRows.
    const groups=[...new Set(ids.map(id=>id.split(' #')[0]))];
    const audit=r.credentialCleanup;
    if(groups.length!==53 || !Array.isArray(audit) || audit.length!==groups.length ||
       r.profile!==profile || !data.configurationDigest || r.configurationDigest!==data.configurationDigest ||
       r.profileChecks!==(profile==='current'?53:0))return false;
    if(!audit.every((x,i)=>x && x.group===groups[i] && x.before===0 && x.afterHooks===0 &&
        x.remaining===0 && x.interrupted===false))return false;
    data.credentialCleanup=audit.map(({group,before,afterHooks,remaining,interrupted})=>
        ({group,before,afterHooks,remaining,interrupted}));
    data.profileChecks=r.profileChecks;
    const required=['hid-1 #1 P-1','nfc-1 #1 P-1','Authr-Generic-1 #1 P-1',
        'Authr-ClientPin2-GetPinToken #8 F-5','Authr-ClientPin2-GetPinUvAuthTokenUsingPinWithPermissions #5 F-1'];
    return required.every(id=>r.rows.some(row=>row.id===id&&row.status==='passed'));
}
function fullRows(data,final){
    const reports=[];
    for(const name of names){
        const view={...data,rows:[],hooks:[]};
        const complete=singleFull(view,final,name);
        reports.push({name,view,complete});
    }
    data.rows=reports.flatMap(x=>x.view.rows);
    data.hooks=reports.flatMap(x=>x.view.hooks);
    data.audits=Object.fromEntries(reports.map(({name,view})=>[name,view.credentialCleanup]));
    const active=reports.find(x=>!x.complete)||reports.at(-1);
    for(const field of ['phase','credentialCleanup','profileChecks','attestationChecks'])
        if(active.view[field]!=null)data[field]=active.view[field];
    if(final&&build.files['fidont-native-cases']){
        data.qualification={arch:build.arch,session:requested,configurationDigest:data.configurationDigest,
          vm:build.fidont_commit,opensk:build.opensk_commit,suite:build.suite_content_sha256,
          native:build.files['fidont-native-cases'],referenceHash:build.files['reference.cjs'],
          encoding:build.files['encoding.bundle.cjs'],correlation:build.files['correlation.json'],
          supplement:build.files['encoding-correlation.json'],results:{}};
        for(const {name,view} of reports){
            const raw=read(dir+'full-'+name+'.json');
            data.qualification.results[name]=require('node:crypto').createHash('sha256').update(raw).digest('hex');
            data.qualification.results[name+'Rows']=require('node:crypto').createHash('sha256').update(JSON.stringify(view.rows)).digest('hex');
        }
    }
    if(runner==='both'){
        const [a,b]=reports.map(x=>x.view.rows);
        data.differences=a.filter((x,i)=>x.id!==b[i]?.id||x.status!==b[i]?.status||
           (x.status==='skipped'&&x.reason!==b[i]?.reason)).map(x=>x.id);
        if(data.differences.length)return false;
    }
    return reports.every(x=>x.complete);
}
function singleFull(data,final,name){
    const parse=p=>{try{return JSON.parse(read(p))}catch{return null}};
    const receipt=parse(dir+'full-'+name+'.json')||(!build.files['fidont-native-cases']&&name==='reference'?parse(dir+'full.json'):null);
    const r=receipt||parse(dir+'progress.json');
    if(!r || r.session!==requested || r.runner!==name || r.source!==build.reference ||
       r.mode!=='full' || r.platform!==({arm64:'arm64',amd64:'x64'})[build.arch] ||
       bus!=='both'||!Array.isArray(r.rows)||r.rows.length!==578)return false;
    const ids=r.rows.map(x=>x?.id);
    if(ids.some(x=>typeof x!=='string'||x.includes('\n'))||
       require('node:crypto').createHash('sha256').update(ids.join('\n')).digest('hex')!==rules.inventory)return false;
    const partial=parse('/run/fidont-test/partial');
    if(!receipt&&Array.isArray(partial)&&Number.isInteger(r.offset)&&r.offset>=0&&
        partial.every((x,i)=>x&&x.id===ids[r.offset+i]))r.rows.splice(r.offset,partial.length,...partial);
    const reasons=['BLE unavailable','Suite precondition','Interactive selection','Assertion','Execution','Missing runtime binding','Type error','Incomplete group','Group timeout','Group interrupted','Retry invalidates qualification'];
    for(const row of r.rows){
        if(!['passed','failed','running','pending','skipped'].includes(row.status)||
           (row.reason!==undefined&&!reasons.includes(row.reason)&&
            !(typeof row.reason==='string'&&/^(APDU 0x[0-9a-f]{4}|CTAP 0x[0-9a-f]{2})$/.test(row.reason)))||
           (row.ms!==undefined&&(!Number.isSafeInteger(row.ms)||row.ms<0)))return false;
    }
    data.rows=r.rows.map(({id,status,ms,reason})=>({runner:name,id,status,ms,reason}));
    if(!final)data.phase=data.rows.find(x=>x.status==='running')?.id||'Full authenticator suite';
    if(!final&&Array.isArray(r.attestation)&&!r.offset&&data.rows.every(row=>row.status==='pending'))
        data.phase='Attestation checks completed · '+r.attestation.filter(x=>x?.verified===true).length;
    if(Array.isArray(r.hooks))data.hooks=r.hooks.filter(h=>ids.some(id=>id.split(' #')[0]===h));
    if(receipt&&build.files['fidont-native-cases']){
        if(!Array.isArray(r.encoding)||r.encoding.length!==16||!Array.isArray(r.coverageErrors)||r.coverageErrors.length)return false;
        if(name==='rust'&&r.nativeRows?.length!==885)return false;
        const expected=require('./encoding-correlation.json').records;
        const byKey=new Map(r.encoding.map(x=>[x.transport+':'+x.key,x]));
        for(const busName of ['hid','ccid'])for(const rec of expected){
            const e=byKey.get(busName+':'+rec.key);
            if(e?.partition!==(name==='rust'?'encoding-rust':'encoding-js')||e.status!=='passed'||
               JSON.stringify(e.algorithms)!==JSON.stringify(rec.algorithms))return false;
        }
        data.rows.push(...expected.map(x=>({runner:name,id:x.key,status:'passed'})));
    }
    return receipt?.ok===true && auditGroups(data,r,ids) && r.hooks?.length===0 && data.rows.some(x=>x.status==='passed') &&
        data.rows.every(x=>x.status==='passed'||(x.status==='skipped'&&['BLE unavailable','Suite precondition','Interactive selection'].includes(x.reason)));
}
const stages=['baseline','injected','automatic','repeat','repeated','clear','restart'];
function scenario(fault){
    if(build.rust_only)return {version:1,id:'public-'+fault};
    const map=require('./correlation.json');
    const ref=map.negative.scenarios[fault];
    assert.equal(map.negative.version,1);
    const source=map.records.find(r=>r.rustId===ref.rustId);
    for(const k of ['id','definition','handlerHash','operation'])assert.equal(source[k],ref[k]);
    assert.equal(ref.operation,fault==='raw'?'Op::AssertionResponse(4)':'Op::Extra("Metadata-Stmt-1",32)');
    return {version:1,...ref};
}
function expectedStep(session,name,b,fault,step,daemon,transaction=null){
    const i=stages.indexOf(step);
    const injected=[1,3,4].includes(i);
    return {session,name,b,fault,step,daemon,transaction,scenario:scenario(fault),
        count:[0,1,1,2,3,3,0][i],command:fault==='raw'?2:4,
        verdict:injected?'rejected':'accepted',reason:injected?({raw:'ES256 encoding',aaguid:'missing AAGUID',versions:'missing versions'})[fault]:'clean',
        helper:'ok',delivery:injected?'written':'unchanged'};
}
function summary(final,restored){
    const session=requested;
    const data={session,profile,runner,bus,mode,arch:build.arch,source:build.source_sha256,reference:build.reference,
        vm:build.fidont_commit,opensk:build.opensk_commit,referenceHash:build.files['reference.cjs'],
        nativeHash:(mode==='full'||mode.startsWith('neg'))&&build.files['fidont-native-cases']||build.files['fidont-test'],development:build.source_dirty||!!build.reference_dirty,
        sharedDriver:build.rust_only?'Rust checks over simulated USB. Node coordinates the isolated fixture.':'Node coordinates lifecycle restarts, discovery and metadata comparisons',
        started:Number(read(saved+'.started'))*1000,
        state:'running',phase:'Preparing simulated USB',rows:[],console:consoleLines(session)};
    {
        const config=read(saved+'.profile');
        if(config && JSON.parse(config).session===session)data.configuration=JSON.parse(config);
    }
    data.factoryProfile=data.configuration?.factory;
    data.configurationDigest=data.configuration?.digest;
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
    const expected=cases(bus,mode,data.configuration);
    const limited=data.configuration?.alwaysUv||data.configuration?.credential.includes(-7);
    if(mode==='regression'&&profile==='current'&&data.configuration){
        data.unverified=require('./metadata.json').authenticatorGetInfo.algorithms.map(x=>x.alg)
            .filter(a=>![-7,-59,-60].includes(a)&&!data.configuration.credential.includes(a));
    }
    const current=read('/run/fidont-test/current')||read(dir+'current');
    data.elapsed=Math.max(0,Math.floor((Date.now()-data.started)/1000));
    if(!final&&cancelled)data.phase='Cancelling and restoring USB';
    let complete=true;
    if(mode.startsWith('neg')){
        const lines=read(dir+'negative').split('\n').filter(Boolean);
        let cursor=0;
        const faults=mode==='negative'?['versions','aaguid','raw']:[mode.slice(3)];
        data.negative=true;
        const seen=new Set();
        for(const name of names)for(const b of bus==='both'?['hid','ccid']:[bus])for(const fault of faults){
            const id=b+' · '+({versions:'Missing versions',aaguid:'Missing AAGUID',raw:'Raw ES256 assertion'})[fault];
            const uv=fault==='raw'&&data.configuration?.alwaysUv;
            // Old receipts without proof of UV cannot qualify a mandatory-UV profile.
            let legacy=false;
            if(uv&&lines[cursor]){
                try{
                    const first=JSON.parse(lines[cursor]);
                    legacy=first.step==='baseline'&&first.verdict==='accepted'&&first.uv===undefined;
                }catch{} // Malformed receipts fail validation below.
            }
            const blocked=fault==='raw'&&(data.configuration?.credential.includes(-7)||legacy);
            let reason=blocked?'BLOCKED · ES256 disabled or missing UV evidence':'',first;
            const receipts=[];
            if(!blocked)for(const step of stages){
                let record;
                try{
                    record=JSON.parse(lines[cursor++]);
                    const token=record.daemon;
                    assert(/^[0-9a-f]{32}$/.test(token));
                    if(step==='baseline'||step==='restart'){
                        assert(!seen.has(token));seen.add(token);
                        if(!first)first=token;
                    }else assert.equal(token,first);
                    const expected=expectedStep(session,name,b,fault,step,token,record.transaction);
                    if(expected.verdict==='rejected')assert(Number.isSafeInteger(record.transaction)&&record.transaction>=0);
                    else assert.equal(record.transaction,null);
                    if(uv)expected.uv=true;
                    assert.deepEqual(record,expected);
                    receipts.push(expected);
                }catch{
                    const category=['MISSED','WRONG FAILURE','RECOVERY FAILED'].includes(record?.outcome)?record.outcome:'INVALID';
                    if(!reason&&final)reason=category+' · '+step;
                }
            }
            const ok=receipts.length===stages.length;
            if(!ok)complete=false;
            data.rows.push({runner:name,id,status:ok?'passed':blocked?'skipped':final?'failed':'pending',
                reason:ok?'DETECTED · clean recovery':reason,receipts});
        }
        complete=complete&&cursor>0&&cursor===lines.length;
    }else if(mode==='full')complete=fullRows(data,final);
    else for(const name of names){
        const groups=[name];
        if(!build.rust_only&&mode==='regression'&&bus==='both'){
            if(limited){
                data.rows.push({runner:name,id:'Credential lifecycle',status:'skipped',reason:'Requires ES256 without Always UV'});
                if(name==='reference')data.rows.push({runner:name,id:'Original CTAP cases',status:'skipped',reason:'Requires ES256 without Always UV'});
            }else groups.push(name+'-life');
            if(!limited&&name==='reference') groups.push('original');
        }
        for(const group of groups){
            let r;
            try{ r=JSON.parse(read(dir+group+'.json')); }catch{}
            if(r?.session!==session) r=null;
            const pass=r?.ok===true;
            const main=group===name;
            const ids=main?expected:group==='original'?['Original CTAP cases']:['Credential lifecycle'];
            let valid=false;
            try{
                assert(data.configurationDigest && r?.configurationDigest===data.configurationDigest && r.profile===profile);
                validate(r,group,expected,session);valid=true
            }catch{}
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
        if(data.qualification)Object.assign(data.qualification,{restored,cleanup:data.cleanup});
        data.usb=read(dir+'usb.log').match(/^unexpected=(\d+)$/m)?.[1]??'unknown';
        data.diagnostics=read(dir+'failure.txt').split('\n').filter(v=>/^(exit|daemon_errors)=\d+$/.test(v));
        if(cancelled&&restored){data.state='cancelled';data.phase='Cancelled · USB and original store verified';return data}
    }
    if(final&&restored){
        if(data.negative&&data.cleanup&&data.rows.some(r=>r.status==='skipped')&&data.rows.every(r=>r.status!=='failed')){
            data.phase='BLOCKED · ES256 or verified UV evidence unavailable · Original store verified';
        }else if(process.env.SERVICE_RESULT==='success'&&data.fixture==='passed'&&data.cleanup){
            data.state='passed';
            data.phase=(data.negative?'Negative controls detected · ':'')+'USB restored · Original store verified';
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
    case 'negative-step': {
        const [name,b,fault,attempt,metadata]=process.argv.slice(3);
        assert(mode.startsWith('neg')&&names.includes(name)&&['hid','ccid'].includes(b));
        assert(['raw','versions','aaguid'].includes(fault)&&stages.includes(attempt));
        const config=JSON.parse(read(saved+'.profile'));
        assert.equal(config.session,requested);
        if(fault==='raw'&&config.credential.includes(-7)){console.log('blocked');return}
        const base='http://127.0.0.1:18088';
        const api=async(path,method='GET')=>{
            const r=await fetch(base+'/api/'+path,{method,headers:{Origin:base,'X-FIDOnt-Test':'negative'},signal:AbortSignal.timeout(12000)});
            assert.equal(r.status,200);
            return r.json();
        };
        const clean=await api('negative');
        const receipt=expectedStep(requested,name,b,fault,attempt,clean.session);
        const injected=receipt.verdict==='rejected';
        const repeat=fault+' '+b+' repeat';
        let outcome='INVALID';
        try{
            assert.equal(clean.state,'fixture');
            assert.equal(clean.count,receipt.count-Number(injected));
            assert.equal(clean.armed,['repeated','clear'].includes(attempt)?repeat:'');
            fs.writeFileSync('/run/fidont-test/live.json',JSON.stringify(await api('metadata')));
            if(['injected','repeat'].includes(attempt)){
                const kind=attempt==='repeat'?'repeat':'once';
                assert.equal((await api('negative?'+fault+'&'+b+'&'+kind+'&'+(fault==='raw'?'es256':'any'),'POST')).armed,fault+' '+b+' '+kind);
            }
            if(attempt==='clear')assert.equal((await api('negative?clear','POST')).armed,'');
            const probe=injected?fault:fault==='raw'?'clean':'info';
            const rust=name==='rust';
            const args=rust?['negative-'+probe,b]:['reference.cjs','negative',metadata,b,probe];
            const env={...process.env};
            const uv=fault==='raw'&&config.alwaysUv;
            delete env.FIDONT_NEGATIVE_UV;
            if(uv)env.FIDONT_NEGATIVE_UV=attempt;
            if(rust&&!build.rust_only)env.FIDONT_NATIVE_PROBE='1';
            const child=require('node:child_process').spawnSync(rust?'./fidont-test':'./node',args,{encoding:'utf8',timeout:90000,env});
            const after=await api('negative');
            assert.equal(after.session,clean.session);
            assert(!child.error&&!child.signal);
            if(child.status!==0){
                if(child.status===20)outcome=injected?'MISSED':'RECOVERY FAILED';
                if(child.status===21)outcome=injected?'WRONG FAILURE':attempt==='baseline'?'INVALID':'RECOVERY FAILED';
                throw Error('probe failed');
            }
            if(rust)assert.equal(child.stdout.trim(),uv?'verified uv':'verified');
            else {
                const r=JSON.parse(child.stdout);
                assert(r.ok&&r.probe===probe&&r.session===requested);
                if(uv)assert.equal(r.uv,true);
            }
            assert.equal(after.armed,['repeat','repeated'].includes(attempt)?repeat:'');
            assert.equal(after.count,receipt.count);
            assert.equal(after.events.length,receipt.count);
            for(const [i,e] of after.events.entries()){
                assert(e.id===i+1&&e.bus===b&&e.command===receipt.command&&e.state==='written');
                assert.equal(after.history[i],[i+1,b,fault].join(' '));
            }
            if(uv)receipt.uv=true;
            if(injected)receipt.transaction=after.events.at(-1).transaction;
            fs.appendFileSync(dir+'negative',JSON.stringify(receipt)+'\n');
        }catch{
            fs.appendFileSync(dir+'negative',JSON.stringify({session:requested,name,b,fault,step:attempt,outcome})+'\n');
            throw Error('negative step '+outcome);
        }
        return;
    }
    case 'check':
        if(build.rust_only)assert(runner==='rust'&&['integrity','regression','negative','negraw','negversions','negaaguid'].includes(mode));
        for(let attempt=0;attempt<3;attempt++){
            try{
                await check();
                await require('./profiles.cjs').capture(requested,profile);
                return;
            }catch(error){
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
            }else if(req.method==='GET'&&/^\/api\/logs(?:\?since=\d+)?$/.test(req.url)){
                const since=Number(req.url.split('=')[1]||0);
                const events=consoleLines(requested);
                const lines=events.map((text,i)=>({seq:i+1,text})).filter(item=>item.seq>since);
                res.setHeader('Content-Type','application/json');
                res.end(JSON.stringify({stream:requested,next_seq:events.length+1,lines}));
            }else if(req.method==='GET'&&req.url==='/api/conformance'){
                res.setHeader('Content-Type','application/json');
                res.end(JSON.stringify(summary(false)));
            }else if(req.method==='GET'&&req.url==='/'){
                res.setHeader('Content-Type','text/html; charset=utf-8');
                res.end('<meta charset="utf-8"><meta http-equiv="refresh" content="3"><title>Conformance tests</title>'+
                    '<h2>Conformance tests running</h2><p>The dashboard will return automatically.</p><pre>'+
                    consoleLines(requested).slice(-50).join('\n')+'</pre>');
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
module.exports={expectedStep,stages,scenario,verifyMatrix,cases,summary,formatEvent,consoleLines};
