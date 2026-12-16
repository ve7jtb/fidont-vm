'use strict';
// Expose only test names and outcomes during maintenance. No dashboard actions.
const fs=require('node:fs');
const assert=require('node:assert/strict');
const dir='/run/fidont-qualification/';
const saved='/run/fidont-dashboard-restore';
const read=p=>{try{return fs.readFileSync(p,'utf8').trim()}catch{return ''}};
const [mode,runner,bus]=read('/run/fidont-dashboard-job').split(' ');
const build=require('./build.json');
const names=runner==='both'?['rust','reference']:[runner];
function cases(bus,mode){
    const buses=bus==='both'?['hid','ccid']:[bus];
    const list=buses.map(x=>'info.'+x);
    if(mode==='regression') for(const n of [-7,-59,-60]) for(const b of buses)
        list.push([bus==='both'?'cross':'same',b,bus==='both'?(b==='hid'?'ccid':'hid'):b,n].join('.'));
    return list;
}
function summary(final,restored){
    const session=read(saved+'.session');
    const data={session,runner,bus,mode,arch:build.arch,source:build.source_sha256,reference:build.reference,
        state:'running',phase:'Preparing simulated USB',rows:[]};
    if(final){
        data.state='failed';
        data.completed=new Date().toISOString();
        data.restored=restored;
        data.phase=restored?'Test run interrupted':'Check VM service and USB status';
    }
    if(!session||read(dir+'session')!==session) {
        data.phase='Preflight failed. Check the VM configuration, test files and USB mode.';
        return data;
    }
    const phase=read(dir+'phase');
    if(!final) data.phase=phase||data.phase;
    const events=(read('/run/fidont-test/events')||read(dir+'events')).split('\n');
    const expected=cases(bus,mode);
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
            const valid=pass&&(main?JSON.stringify(r.cases)===JSON.stringify(expected):
                group==='original'?r.groups.flatMap(g=>g.results).length===7:
                r.target===name&&r.cases[0]==='resident.pin.management.reset');
            if(!valid) complete=false;
            for(const [i,id] of ids.entries()){
                const event=main&&events.find(x=>x.startsWith(name+' '+id+' '));
                const ms=event?Number(event.split(' ')[2]):r?.elapsed_ms?.[i];
                const status=valid||(!pass&&event)?'passed':final?(phase===group?'failed':'incomplete'):'pending';
                data.rows.push({runner:name,id,status,ms:group==='original'?undefined:ms});
            }
            if(r?.metadata) data.metadata=r.metadata;
            if(r?.groups) data.groups=r.groups;
        }
    }
    if(final&&restored){
        if(process.env.SERVICE_RESULT==='success'&&complete&&read(dir+'status')==='passed'
            &&read(dir+'cleanup.log').includes('store=preserved')&&read(dir+'usb.log').includes('unexpected=0')){
            data.state='passed';
            data.phase='USB restored · Original store verified';
        } else data.phase='Failed during '+(phase||'setup')+' · Original store verified';
    }
    return data;
}
async function check(){
    const status=await fetch('http://127.0.0.1:8080/api/status',{signal:AbortSignal.timeout(4000)}).then(r=>r.json());
    assert.equal(status.waiting_for_up,false);
    assert.equal(status.usb_mode,'virtualhere');
    assert.equal(status.usb_profile,'composite');
    assert(status.hid_connected&&status.ccid_connected);
    assert.equal(status.build.source_sha256,build.source_sha256);
    const pid=require('node:child_process').execFileSync('systemctl',['show','-p','MainPID','--value','fidont-pi'],{encoding:'utf8'}).trim();
    assert.equal(fs.readlinkSync('/proc/'+pid+'/exe'),'/usr/local/bin/fidont-pi');
    assert.equal(require('node:crypto').createHash('sha256').update(fs.readFileSync('/proc/'+pid+'/exe')).digest('hex'),build.files['fidont-pi']);
}
async function main(){
    switch(process.argv[2]){
    case 'check':return check();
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
            if(req.method==='GET'&&req.url==='/api/conformance'){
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
