// Exercise the real dashboard aggregator with in-memory fixture receipts.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const vm=require('node:vm');
const code=fs.readFileSync(__dirname+'/dashboard.cjs','utf8');
const dir='/run/fidont-qualification/';
for(const runner of ['rust','reference','both'])for(const bus of ['hid','ccid','both'])for(const mode of ['integrity','regression']){
    const files={
        '/run/fidont-dashboard-job':[mode,runner,bus].join(' '),
        '/run/fidont-dashboard-restore.session':'abc',
        [dir+'session']:'abc',[dir+'status']:'passed',[dir+'usb.log']:'unexpected=0',
        [dir+'cleanup.log']:'store=preserved'
    };
    const context={module:{},process:{env:{SERVICE_RESULT:'success'}},require(name){
        if(name==='node:fs')return {readFileSync:p=>files[p]||''};
        if(name==='./build.json')return {arch:'arm64'};
        return require(name);
    }};
    vm.runInNewContext(code,context);
    const {summary,cases}=context.module.exports;
    const names=runner==='both'?['rust','reference']:[runner];
    for(const name of names){
        const ids=cases(bus,mode);
        assert.equal(ids.length,(mode==='regression'?4:1)*(bus==='both'?2:1));
        if(bus!=='both')assert(ids.every(id=>id.includes('.'+bus)));
        const receipt={session:'abc',ok:true,cases:ids,elapsed_ms:ids.map(()=>1)};
        files[dir+name+'.json']=JSON.stringify(receipt);
        files[dir+name+'-life.json']=JSON.stringify({...receipt,target:name,cases:['resident.pin.management.reset']});
        files[dir+'original.json']=JSON.stringify({...receipt,groups:[{results:Array(7).fill('pass')}]});
    }
    assert.equal(summary(false).state,'running');
    assert.equal(summary(true,true).state,'passed');
    assert.equal(summary(true,false).state,'failed');
    files[dir+'usb.log']='unexpected=1';
    assert.equal(summary(true,true).state,'failed');
    files[dir+'usb.log']='unexpected=0';
    delete files[dir+names[0]+'.json'];
    assert.equal(summary(true,true).state,'failed');
}
console.log('All 18 dashboard combinations and failure checks passed');
