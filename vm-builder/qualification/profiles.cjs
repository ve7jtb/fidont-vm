'use strict';
const fs = require('node:fs');
const assert = require('node:assert/strict');
const saved = '/run/fidont-dashboard-restore.profile';
const state = '/run/fidont-test/';
const read = file => JSON.parse(fs.readFileSync(file));
const write = (file,data) => fs.writeFileSync(file,JSON.stringify(data),{mode:0o600});

async function api(port,path,post=false) {
    const res = await fetch('http://127.0.0.1:'+port+'/api/'+path,{
        method:post?'POST':'GET', redirect:'error',signal:AbortSignal.timeout(15000),
        headers:post?{'X-Fidont-Attestation':'update'}:{}
    });
    assert(res.ok,'Profile request failed '+res.status);
    return res.json();
}

// Never serialize the original status, metadata, identity, counters or store.
async function capture(session) {
    const status = await api(8080,'status');
    const {authenticatorGetInfo:info} = await api(8080,'metadata');
    const profile = select(status,info);
    assert.deepEqual(select(await api(8080,'status'),info),profile,'Configuration changed');
    write(saved,{session,...profile});
}

function select(status,info) {
    const a = status.authenticator, trust = status.attestation_trust;
    const flag = v => {assert.equal(typeof v,'boolean');return v};
    const format = v => {assert(['packed','none','mtc'].includes(v));return v};
    const disabled = list => list.filter(x=>!flag(x.enabled)).map(x=>{
        assert(Number.isSafeInteger(x.alg)&&x.alg<0);return x.alg;
    });
    assert.equal(info.options.ep,flag(a.enterprise_enabled));
    assert.equal(info.options.clientPin,flag(a.pin_set));
    assert.equal(info.minPINLength,a.min_pin_length);
    assert(Number.isInteger(info.minPINLength)&&info.minPINLength>=4&&info.minPINLength<=63);
    assert.equal(info.options.makeCredUvNotRqd,!flag(info.options.alwaysUv));
    assert.deepEqual(info.algorithms.map(x=>x.alg),status.algorithms.credential.filter(x=>x.enabled).map(x=>x.alg));
    const omitted = ['Device identity, attestation keys, trust anchors and credentials stay isolated'];
    if(a.pin_set) omitted.push('PIN excluded. Tests set their own PIN');
    if(flag(info.forcePINChange)) omitted.push('Forced PIN change requires the original PIN state');
    if(!a.enterprise_enabled && trust.enterprise_default!=='packed') omitted.push('Inactive enterprise format excluded');
    const packed = status.packed_attestation;
    const batch = ['p256','p384','p521','mldsa65','mldsa87'].includes(packed.batch_key) &&
        ['p256','p384','p521','rsa4096','mldsa65','mldsa87'].includes(packed.cert_sig)
        ? [packed.batch_key,packed.cert_sig] : null;
    if(!batch) omitted.push('Batch certificate uses the test issuer');
    return {ep:a.enterprise_enabled,alwaysUv:info.options.alwaysUv,minPINLength:info.minPINLength,
        credential:disabled(status.algorithms.credential),preview_sign:disabled(status.algorithms.preview_sign),
        pq:format(trust.pq_default),enterprise:a.enterprise_enabled?format(trust.enterprise_default):'packed',
        batch,omitted};
}

function requested(){
    const p = read(saved);
    assert(p.session && p.session===process.env.FIDONT_SESSION && process.env.FIDONT_DASHBOARD_JOB==='1');
    assert.equal(fs.readFileSync(state+'dashboard-owner','utf8').trim(),p.session);
    return p;
}

async function apply(p) {
    const get = path=>api(18088,path);
    const post = async path=>{
        const reply = await api(18088,path,true);
        if(!reply.revision || !reply.kind) return;
        for(let i=0;i<100;i++){
            const result=await get('revision?kind='+reply.kind+'&revision='+reply.revision);
            if(result.state==='committed')return;
            assert(['applying','queued'].includes(result.state));
            await new Promise(r=>setTimeout(r,100));
        }
        throw Error('Timed out applying profile');
    };
    for(const scope of ['credential','preview_sign'])
        if(p[scope].length) await post('algorithms?scope='+scope+'&disabled='+p[scope].join(','));
    if(p.batch) await post('attestation?batch_key='+p.batch[0]+'&cert_sig='+p.batch[1]);
    if(p.ep) await post('attestation/enterprise?enabled=true');
    if(p.pq!=='packed') await post('attestation/pq-default?format='+p.pq);
    if(p.enterprise!=='packed') await post('attestation/enterprise-default?format='+p.enterprise);
    const status = await get('status');
    const live = await get('metadata');
    const actual = select(status,live.authenticatorGetInfo);
    for(const k of ['ep','alwaysUv','minPINLength','credential','preview_sign','pq','enterprise','batch'])
        assert.deepEqual(actual[k],p[k],'Profile mismatch '+k);
    assert.equal(status.authenticator.pin_set,false);
    return live;
}

// Compute claims from the reviewed factory statement and the allowlist.
// The response under test must never become its own expected value.
function expected(factory,p){
    const result = structuredClone(factory);
    const info = result.authenticatorGetInfo;
    Object.assign(info.options,{ep:p.ep,alwaysUv:p.alwaysUv,makeCredUvNotRqd:!p.alwaysUv});
    if(p.alwaysUv)info.versions=info.versions.filter(v=>v!=='U2F_V2');
    info.minPINLength=p.minPINLength;
    const algs=info.algorithms;
    assert.equal(algs.length,result.authenticationAlgorithms.length);
    assert(p.credential.every(id=>algs.some(x=>x.alg===id)));
    result.authenticationAlgorithms=result.authenticationAlgorithms.filter((_,i)=>!p.credential.includes(algs[i].alg));
    info.algorithms=algs.filter(x=>!p.credential.includes(x.alg));
    assert(info.algorithms.length);
    if(p.batch && !p.ep){
        info.attestationFormats=['packed'];
        info.extensions=info.extensions.filter(x=>x!=='mtc-debug');
    }
    return result;
}

function native(p){
    return [Number(p.ep),Number(p.alwaysUv),p.minPINLength,Number(!p.batch||p.ep),p.credential.join(',')].join(':');
}

async function prepare(){
    const p=requested();
    const metadata=expected(read('metadata.json'),p);
    const live=await apply(p);
    const info=structuredClone(live.authenticatorGetInfo);
    for(const key of ['remainingDiscoverableCredentials','encIdentifier','encCredStoreState'])delete info[key];
    assert.deepEqual(info,metadata.authenticatorGetInfo);
    assert.deepEqual(live.authenticationAlgorithms,metadata.authenticationAlgorithms);
    write(state+'expected.json',metadata);
    write(state+'live.json',live);
    process.stdout.write(native(p));
}
module.exports={capture,select,expected,native};
if(require.main===module && process.argv[2]==='policy'){
    const p=requested();
    process.stdout.write(p.minPINLength+' '+Number(p.alwaysUv)+'\n');
}else if(require.main===module)prepare().catch(e=>{console.error(e);process.exitCode=1});
