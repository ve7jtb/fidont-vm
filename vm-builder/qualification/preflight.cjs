// Inspect the installed daemon before the disposable fixture takes over.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const crypto = require('node:crypto');
const {execFileSync} = require('node:child_process');

const digest = path => crypto.createHash('sha256').update(fs.readFileSync(path)).digest('hex');
async function inspect() {
    const build=require('./build.json');
    assert.equal(process.version,build.node_version);
    const identity=['fidont_commit','source_sha256','opensk_commit','vendor_sha256','target'].map(k=>build[k]).join(':');
    assert.equal(execFileSync('./fidont-test',['identity'],{encoding:'utf8'}).trim(),'FIDONT_TEST_ID='+identity+';');
    const pid = execFileSync('systemctl',['show','-p','MainPID','--value','fidont-pi'],{encoding:'utf8'}).trim();
    assert.match(pid,/^[1-9][0-9]*$/);
    const proc = '/proc/'+pid;
    assert.equal(fs.readlinkSync(proc+'/exe'),'/usr/local/bin/fidont-pi');
    const daemon = digest(proc+'/exe');
    assert.equal(daemon,build.files['fidont-pi']);
    assert.equal(digest('/usr/local/bin/fidont-usb-gadget.sh'),build.files['gadget.sh']);
    assert(fs.readFileSync(proc+'/environ','utf8').split('\0').includes('FIDONT_CREDENTIAL_MANAGEMENT=full'));
    const defaults = fs.readFileSync('/etc/default/fidont-pi','utf8').split('\n');
    assert.deepEqual(defaults.filter(x=>/^\s*FIDONT_CREDENTIAL_MANAGEMENT\s*=/.test(x)),['FIDONT_CREDENTIAL_MANAGEMENT=full']);
    async function read(path) {
        const response = await fetch('http://127.0.0.1:8080/'+path,{signal:AbortSignal.timeout(15000)});
        assert.equal(response.status,200);
        return path ? response.json() : response.text();
    }
    const status = await read('api/status');
    for(const [key,value] of Object.entries(status.build)) assert.deepEqual(value,build[key],key);
    assert.equal(status.build.fidont_commit,build.fidont_commit);
    assert.equal(status.credential_management,'full');
    assert.equal(status.authenticator.pin_set,false);
    const list = await read('api/credentials');
    assert.equal(list.total,0);
    assert.equal(list.access,'full');
    const page = await read('');
    assert(page.includes('Manage credentials') && page.includes('Stored Credentials'));
    console.log(JSON.stringify({session:process.env.FIDONT_SESSION,daemon,access:list.access,total:list.total,
        pin_set:status.authenticator.pin_set,dashboard:true,commit:status.build.fidont_commit}));
}
async function ready(read,attempts=40){
    for(let i=0;i<attempts;i++){
        try { return await read(); }
        catch(error){
            if(i+1===attempts || !(error.cause?.code==='ECONNREFUSED'||error.actual===503||error.name==='TimeoutError'))throw error;
            await new Promise(resolve=>setTimeout(resolve,250));
        }
    }
}
if(require.main===module)ready(inspect).catch(error=>{console.error(error);process.exitCode=1;});
module.exports=ready;
