// Exercise the shipped aggregator against independent fixture expectations.
'use strict';
const fs=require('node:fs');
const assert=require('node:assert/strict');
const code=fs.readFileSync(__dirname+'/dashboard.cjs','utf8');
const dir='/run/fidont-qualification/';
const groups=['Authr-Generic-1','Authr-ClientPin1-KeyAgreement','Authr-ClientPin2-KeyAgreement','Authr-MakeCred-Req-1','Authr-GetAssertion-Req-1'];
const labels='factory filtered restored created disable enable pin-set pin-changed deleted reset matrix-reset'.split(' ');
const pins=labels.slice(6,9);
const meta={passed:25,ids:[1,2,3,4,6,7,8,11,13,14,15,16,19,22,24,25,26,27,29,31,32,33,34,35,36].map(i=>'P-'+i),
    pending:[5,17,18,20,28,37,38,39,40,41,42,43].map(i=>'P-'+i),failed:[]};
for(const runner of ['rust','reference','both'])for(const bus of ['hid','ccid','both'])for(const mode of ['integrity','regression']){
    const session='50000000-0000-4000-8000-000000000001';
    const files={'/run/fidont-dashboard-job':[mode,runner,bus,session].join(' '),
        '/run/fidont-dashboard-restore.profile':JSON.stringify({session,digest:'sha',credential:[]}),
        '/run/fidont-dashboard-restore.session':session,[dir+'session']:session,
        [dir+'status']:'passed',[dir+'usb.log']:'disconnect=3\nunexpected=0',
        [dir+'cleanup.log']:'daemon=stopped\ngadget=removed\nfunctionfs=unmounted\nstore=preserved\ntemporary=removed'};
    const context={exports:{}};
    const build={arch:'arm64',files:{'metadata.json':'sha'},source_sha256:'src',reference:'ref'};
    const fake=name=>name==='node:fs'?{readFileSync:p=>files[p]||''}:name==='./build.json'?
        build:require(name);
    new Function('module','require','process',code)(context,fake,{env:{SERVICE_RESULT:'success'}});
    const {summary,formatEvent,consoleLines}=context.exports;
    const time='12:34:56.123Z ';
    const sample=time+'CCID rx 6 49 1 123';
    assert.match(formatEvent(sample),/ClientPIN response .*CTAP error 0x31 .*123 ms/);
    assert.match(formatEvent(time+'HID tx 4 1'),/GetInfo request/);
    assert.match(formatEvent(time+'HID rx 1 0 15068 3'),/15068 B/);
    for(const secret of ['PIN=1234','<script>','credentialId=secret','aabbccdd']){
        assert.equal(formatEvent(sample+' '+secret),null);
        assert.equal(formatEvent(time+'daemon '+secret),null);
    }
    files[dir+'console']=[session,time+'runner rust started',time+'daemon ready',time+'runner reference started',sample,'secret',time+'HID tx 1 9'].join('\n');
    assert.equal(consoleLines(session).length,4);
    assert.equal(summary(false).console.length,4);
    assert.deepEqual(consoleLines('stale'),[]);
    files[dir+'console']='old\n'+sample+'\n';
    assert.deepEqual(consoleLines(session),[]);
    const names=runner==='both'?['rust','reference']:[runner];
    const ids=['info.hid','info.ccid'].filter(x=>bus==='both'||x.endsWith(bus));
    if(mode==='regression')for(const alg of [-7,-59,-60]){
        if(bus==='both')ids.push('cross.hid.ccid.'+alg,'cross.ccid.hid.'+alg);
        else ids.push('same.'+bus+'.'+bus+'.'+alg);
    }
    const base={session,profile:'factory',configurationDigest:'sha',runner:'reference',source:'ref',platform:'arm64',ok:true};
    for(const name of names){
        const receipt={...base,mode,cases:ids,elapsed_ms:ids.map(()=>1),runner:name,
            ...(name==='rust'?{source:'src',platform:'aarch64'}:{metadata:meta})};
        files[dir+name+'.json']=JSON.stringify(receipt);
        files[dir+name+'-life.json']=JSON.stringify({...base,mode:'lifecycle',target:name,cases:['resident.pin.management.reset'],
            elapsed_ms:[1],snapshots:labels.map(label=>({label,capacity:1,filtered:label==='filtered',clientPin:pins.includes(label)}))});
    }
    files[dir+'original.json']=JSON.stringify({...base,mode:'original',elapsed_ms:Array(7).fill(1),
        groups:groups.map((name,i)=>({name,results:i?['P-1']:['P-1','P-2','P-3']}))});
    const verdict=()=>summary(true,true).state;
    assert.equal(summary(false).state,'running');
    assert.equal(verdict(),'passed');
    assert.equal(summary(true,false).state,'failed');
    function reject(path,value){
        const old=files[dir+path];files[dir+path]=value;
        assert.equal(verdict(),'failed',path+' '+value);
        files[dir+path]=old;
    }
    if(mode==='regression'&&runner==='rust'&&bus==='both'){
        build.rust_only=true;
        const old=files[dir+'rust-life.json'];
        delete files[dir+'rust-life.json'];
        assert.equal(verdict(),'passed');
        assert.equal(summary(true,true).rows.length,8);
        build.rust_only=false;
        assert.equal(verdict(),'failed');
        files[dir+'rust-life.json']=old;
    }
    reject('usb.log','disconnect=1\nunexpected=01');
    reject('cleanup.log','store=preserved');
    reject('session','old');
    const name=names[0]+'.json',report=JSON.parse(files[dir+name]);
    for(const patch of [{session:'stale'},{mode:'wrong'},{runner:'other'},{platform:'other'},{source:'wrong'},
        {cases:[]},{cases:[...ids,ids[0]]},{elapsed_ms:ids.map(()=>-1)},{ok:false}])
        reject(name,JSON.stringify({...report,...patch}));
    if(names.includes('reference')){
        const ref=JSON.parse(files[dir+'reference.json']);
        for(const metadata of [null,{...meta,failed:['P-1']},{...meta,pending:[]},{...meta,ids:[]}])
            reject('reference.json',JSON.stringify({...ref,metadata}));
        if(mode==='regression'&&bus==='both'){
            reject('original.json',files[dir+'original.json'].replace('P-2','P-1'));
            reject('reference-life.json',files[dir+'reference-life.json'].replace('matrix-reset','reset'));
        }
    }
    if(ids.length>2){
        delete files[dir+name];
        files[dir+'phase']=names[0];files[dir+'events']=names[0]+' '+ids[0]+' 1';
        files[dir+'current']=names[0]+' '+ids[1];
        assert.deepEqual(summary(true,true).rows.slice(0,3).map(r=>r.status),['passed','failed','skipped']);
        files['/run/fidont-dashboard-restore.cancel']=session;
        assert.equal(verdict(),'cancelled');
    }
}
console.log('All 18 combinations, malformed receipts, interruptions and cancellation checks passed');

// Full results must match the reviewed inventory and cannot hide incomplete runs.
{
    const session='50000000-0000-4000-8000-000000000001';
    const rows=Array.from({length:618},(_,i)=>({id:'case '+i,status:'passed',ms:i}));
    const groups=['hid-1','nfc-1','Authr-Generic-1','Authr-ClientPin2-GetPinToken','Authr-ClientPin2-GetPinUvAuthTokenUsingPinWithPermissions',
        ...Array.from({length:48},(_,i)=>'other'+i)];
    rows.forEach((r,i)=>r.id=groups[Math.min(i,52)]+' #'+(i===3?'8 F-5':i===4?'5 F-1':i<53?'1 P-1':i+' F-2'));
    const credentialCleanup=groups.map(group=>({group,before:0,afterHooks:0,remaining:0,interrupted:false}));
    const inventory=require('node:crypto').createHash('sha256').update(rows.map(x=>x.id).join('\n')).digest('hex');
    const rules={...require('./expectations.json'),inventory};
    const files={'/run/fidont-dashboard-job':'full reference both '+session,
        '/run/fidont-dashboard-restore.profile':JSON.stringify({session,digest:'sha',credential:[]}),
        '/run/fidont-dashboard-restore.session':session,[dir+'session']:session,[dir+'status']:'passed',
        [dir+'usb.log']:'disconnect=1\nunexpected=0',[dir+'cleanup.log']:rules.cleanup.join('\n')};
    const mod={exports:{}};
    new Function('module','require','process',code)(mod,name=>name==='node:fs'?{readFileSync:p=>files[p]||''}:
        name==='./build.json'?{arch:'arm64',reference:'base',files:{'metadata.json':'sha'}}:name==='./expectations.json'?rules:require(name),
        {env:{SERVICE_RESULT:'success'}});
    const receipt={mode:'full',credentialCleanup,profile:'factory',profileChecks:0,configurationDigest:'sha',session,platform:'arm64',runner:'reference',source:'base',rows,ok:true,hooks:[]};
    const check=(patch,state='failed')=>{
        files[dir+'full.json']=JSON.stringify({...receipt,...patch});
        assert.equal(mod.exports.summary(true,true).state,state);
    };
    check({},'passed');
    const matrix=[];
    for(const bus of ['hid','ccid'])for(const enterprise of [false,true])
    for(const preference of ['default','packed','none','mtc']){
        const expected=enterprise?'disabled':preference==='default'?'packed':preference;
        matrix.push({bus,alg:-7,enterprise,preference,expected,actual:expected,verified:true,ep:false});
    }
    const valid=rows=>mod.exports.verifyMatrix({credential:[-59],ep:false},rows,[-7,-59]);
    assert(valid(matrix));
    assert(!valid(matrix.slice(1)));
    for(const patch of [{ep:true},{alg:-59},{verified:false},{actual:'none'},{bus:'ccid'}])
        assert(!valid([{...matrix[0],...patch},...matrix.slice(1)]));
    check({credentialCleanup:undefined});
    check({credentialCleanup:credentialCleanup.slice(1)});
    check({credentialCleanup:[...credentialCleanup].reverse()});
    for(const patch of [{before:1},{remaining:1},{afterHooks:1},{interrupted:true}])
        check({credentialCleanup:[{...credentialCleanup[0],...patch},...credentialCleanup.slice(1)]});
    check({configurationDigest:'wrong'});
    check({profile:'current'});
    check({rows:rows.map((r,i)=>i?{...r,status:'skipped',reason:'Suite precondition'}:r)});
    check({rows:rows.slice(1)});
    check({session:'old'});
    check({hooks:['setup']});
    check({rows:rows.slice().reverse()});
    for(const status of ['running','pending','failed','skipped'])check({rows:[{...rows[0],status},...rows.slice(1)]});
    check({rows:rows.map((r,i)=>i===7?{...r,status:'skipped',reason:'Suite precondition'}:r)},'passed');
    check({rows:[{...rows[0],reason:'credentialId=secret'},...rows.slice(1)]});
    assert.equal(mod.exports.summary(true,true).rows.length,0);
    console.log('Full suite inventory, session, redaction, hook and incomplete result checks passed');
}

// Only an exact ordered receipt from the requested session can earn detection.
for(const mode of ['negative','negversions','negaaguid','negraw']){
    const session='50000000-0000-4000-8000-000000000001';
    const files={'/run/fidont-dashboard-job':[mode,'both','both',session].join(' '),
        '/run/fidont-dashboard-restore.session':session,[dir+'session']:session,
        [dir+'status']:'passed',[dir+'usb.log']:'disconnect=3\nunexpected=0',
        [dir+'cleanup.log']:'daemon=stopped\ngadget=removed\nfunctionfs=unmounted\nstore=preserved\ntemporary=removed'};
    const context={exports:{}};
    const fake=n=>n==='node:fs'?{readFileSync:p=>files[p]||''}:n==='./build.json'?{arch:'arm64',files:{},rust_only:true}:require(n);
    new Function('module','require','process',code)(context,fake,{env:{SERVICE_RESULT:'success'}});
    const records=[];
    for(const runner of ['rust','reference'])for(const bus of ['hid','ccid'])
        for(const fault of mode==='negative'?['versions','aaguid','raw']:[mode.slice(3)])
            for(const step of context.exports.stages){
                const daemon=(Math.floor(records.length/7)*2+Number(step==='restart')).toString(16).padStart(32,'0');
                records.push(JSON.stringify(context.exports.expectedStep(session,runner,bus,fault,step,daemon,["injected","repeat","repeated"].includes(step)?42:null)));
            }
    const run=(lines,restored=true)=>{files[dir+'negative']=lines.join('\n');return context.exports.summary(true,restored)};
    assert.equal(run(records).state,'passed');
    assert.equal(run(records).rows.length,records.length/7);
    assert.equal(run(records,false).state,'failed');
    for(const [at,field,bad] of [[1,'daemon','f'.repeat(32)],[6,'daemon','0'.repeat(32)],[4,'count',2],
            [1,'transaction',null],[1,'helper','retry'],[1,'delivery','generated'],[2,'verdict','rejected'],[1,'scenario',{}],[1,'reason','other']]){
        const altered=records.slice();
        altered[at]=JSON.stringify({...JSON.parse(records[at]),[field]:bad});
        assert.equal(run(altered).state,'failed');
    }
    const event='01:23:45.678Z runner rust ccid raw repeat';
    assert(context.exports.formatEvent(event).includes('repeat'));
    assert.equal(context.exports.formatEvent(event+' secret'),null);
    files['/run/fidont-dashboard-restore.profile']=JSON.stringify({session,alwaysUv:true,credential:[]});
    if(['negative','negraw'].includes(mode))assert(run(records).rows.some(r=>r.reason.startsWith('BLOCKED')));
    delete files['/run/fidont-dashboard-restore.profile'];
    for(const bad of [[],records.slice(1),records.slice(0,-1),records.toReversed(),records.concat(records),
        records.map(x=>x.replace(session,'stale')),records.filter(x=>!x.includes('injected'))])
        assert.equal(run(bad).state,'failed');
}
