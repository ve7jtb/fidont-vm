'use strict';
const fs = require('node:fs');
const assert = require('node:assert/strict');
const RS1 = -65535; // Legacy SHA-1: disabled on fresh stores, absent from factory metadata.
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
function resetMinimum(a){
    const n=a.factory_min_pin_length;
    assert(Number.isInteger(n)&&n>=4&&n<=63);
    return n;
}
async function capture(session,mode) {
    const status = await api(8080,'status');
    if(mode==='factory'){
        const a=status.authenticator;
        assert(['enterprise','consumer'].includes(a.factory_profile));
        assert.equal(typeof a.factory_always_uv,'boolean');
        const policy={factory:a.factory_profile,resetUv:a.factory_always_uv,alwaysUv:a.factory_always_uv,
            ep:false,resetMinimum:resetMinimum(a),minPINLength:resetMinimum(a),pq:'packed',enterprise:'packed',credential:[RS1],preview_sign:[],batch:null,omitted:[]};
        write(saved,{session,...policy,digest:digest(policy)});
        return;
    }
    const {authenticatorGetInfo:info} = await api(8080,'metadata');
    const profile = select(status,info);
    assert.deepEqual(select(await api(8080,'status'),info),profile,'Configuration changed');
    write(saved,{session,...profile,digest:digest(profile)});
}

function select(status,info) {
    const a = status.authenticator, trust = status.attestation_trust;
    const flag = v => {assert.equal(typeof v,'boolean');return v};
    const format = v => {assert(['packed','none','mtc'].includes(v));return v};
    const disabled = list => list.filter(x=>!flag(x.enabled)).map(x=>{
        assert(Number.isSafeInteger(x.alg)&&x.alg<0);return x.alg;
    });
    const factory=a.factory_profile;
    assert(['consumer','enterprise'].includes(factory));
    if(factory==='consumer'){
        assert.equal(a.enterprise_enabled,false);
        assert(!('ep' in info.options));
    }else assert.equal(info.options.ep,flag(a.enterprise_enabled));
    assert.equal(info.authenticatorConfigCommands.includes(1),factory==='enterprise');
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
    return {factory,resetMinimum:resetMinimum(a),resetUv:flag(a.factory_always_uv),ep:a.enterprise_enabled,alwaysUv:info.options.alwaysUv,minPINLength:info.minPINLength,
        credential:disabled(status.algorithms.credential),preview_sign:disabled(status.algorithms.preview_sign),
        pq:format(trust.pq_default),enterprise:a.enterprise_enabled?format(trust.enterprise_default):'packed',
        batch,omitted};
}

function digest(profile){
    return require('node:crypto').createHash('sha256').update(JSON.stringify(profile)).digest('hex');
}
function requested(){
    const p = read(saved);
    assert(p.session && p.session===process.env.FIDONT_SESSION && process.env.FIDONT_DASHBOARD_JOB==='1');
    assert.equal(fs.readFileSync(state+'dashboard-owner','utf8').trim(),p.session);
    const {session,digest:hash,...config}=p;
    assert.equal(hash,digest(config));
    assert.equal(hash,process.env.FIDONT_CONFIG_DIGEST);
    return p;
}

async function apply(p,restore=false) {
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
    // Verify the default without writing it back and masking a bad reset.
    if(!restore && !(p.credential.length===1 && p.credential[0]===RS1))
        await post('algorithms?scope=credential&disabled='+p.credential.join(','));
    if(!restore && p.preview_sign.length)
        await post('algorithms?scope=preview_sign&disabled='+p.preview_sign.join(','));
    if(!restore && p.batch) await post('attestation?batch_key='+p.batch[0]+'&cert_sig='+p.batch[1]);
    if(p.ep) await post('attestation/enterprise?enabled=true');
    if(p.pq!=='packed') await post('attestation/pq-default?format='+p.pq);
    if(p.enterprise!=='packed') await post('attestation/enterprise-default?format='+p.enterprise);
    const status = await get('status');
    const live = await get('metadata');
    assert.equal(status.attestation_trust.batch_mtc,true);
    assert.equal(status.attestation_trust.enterprise_mtc,p.factory==='enterprise');
    const actual = select(status,live.authenticatorGetInfo);
    for(const k of ['factory','resetMinimum','resetUv','ep','alwaysUv','minPINLength','credential','preview_sign','pq','enterprise','batch'])
        assert.deepEqual(actual[k],p[k],'Profile mismatch '+k);
    assert.equal(status.authenticator.pin_set,false);
    return live;
}

// Compute claims from the reviewed factory statement and the allowlist.
// The response under test must never become its own expected value.
// The checked VM seed contains both MTC roles. A classical issuer rotation
// replaces cKey/cX5c only. Verify the provisioned roles independently at apply.
function provision(factory) {
    assert.equal(factory.mtcTrustAnchors.length,2);
    assert.deepEqual(factory.attestationFormats,['mtc','packed']);
    assert.equal(require('node:crypto').createHash('sha256').update(Buffer.from(
        factory.attestationRootCertificates[0],'base64')).digest('hex'),
        '5f468ea04120261ba2707989b83b8eaf40ce690a51f2a2ac13e28a988497c1f2');
    return {batch:true,enterprise:true};
}
function supportsMtc(p,roles) {
    return roles.batch || (p.ep && roles.enterprise);
}
function issuer(batch){
    return require('node:child_process').execFileSync('./fidont-test',['profile-issuer',...batch],
        {timeout:20000}).toString('base64');
}
function expected(factory,p,roles=provision(factory),root=issuer){
    const result = structuredClone(factory);
    const info = result.authenticatorGetInfo;
    Object.assign(info.options,{ep:p.ep,alwaysUv:p.alwaysUv,makeCredUvNotRqd:!p.alwaysUv});
    if(p.factory==='consumer'){
        assert(!p.ep);
        delete info.options.ep;
        info.authenticatorConfigCommands=info.authenticatorConfigCommands.filter(x=>x!==1);
        roles={...roles,enterprise:false};
    }
    if(p.alwaysUv)info.versions=info.versions.filter(v=>v!=='U2F_V2');
    info.minPINLength=p.minPINLength;
    const algs=info.algorithms;
    assert.equal(algs.length,result.authenticationAlgorithms.length);
    assert(p.credential.every(id=>id===RS1 || algs.some(x=>x.alg===id)));
    result.authenticationAlgorithms=result.authenticationAlgorithms.filter((_,i)=>!p.credential.includes(algs[i].alg));
    info.algorithms=algs.filter(x=>!p.credential.includes(x.alg));
    assert(info.algorithms.length);
    if(!supportsMtc(p,roles)){
        info.attestationFormats=['packed'];
        info.extensions=info.extensions.filter(x=>x!=='mtc-debug');
    }
    result.attestationFormats=[...info.attestationFormats];
    const anchors=result.mtcTrustAnchors.filter((_,i)=>i===0?roles.batch:roles.enterprise);
    if(supportsMtc(p,roles))result.mtcTrustAnchors=anchors;
    else delete result.mtcTrustAnchors;
    const [mtc,packed]=result.attestationRootCertificates;
    result.attestationRootCertificates=[...(supportsMtc(p,roles)?[mtc]:[]),p.batch?root(p.batch):packed];
    result.userVerificationDetails=result.userVerificationDetails.filter(group=>
        !p.alwaysUv||group.some(method=>method.userVerificationMethod==='passcode_external'));
    for(const method of result.userVerificationDetails.flat())
        if(method.userVerificationMethod==='passcode_external')method.caDesc.minLength=p.minPINLength;
    const label=p.batch?'Packed Batch: '+p.batch[0]+' / Root+Leaf: '+p.batch[1]:'External batch';
    result.description='Fidont Post-Quantum Authenticator ('+label+', '+info.algorithms.length+' algorithms enabled)';
    return result;
}

function native(p,roles=provision(read("metadata.json"))){
    return [Number(p.ep),Number(p.alwaysUv),p.minPINLength,Number(supportsMtc(p,roles)),p.credential.join(',')].join(':');
}

async function prepare(){
    const p=requested();
    const metadata=expected(read('metadata.json'),p);
    const live=await apply(p,process.argv[2]==='restore');
    const info=structuredClone(live.authenticatorGetInfo);
    for(const key of ['remainingDiscoverableCredentials','encIdentifier','encCredStoreState'])delete info[key];
    assert.deepEqual(info,metadata.authenticatorGetInfo);
    for(const key of ['authenticationAlgorithms','userVerificationDetails','attestationFormats',
        'attestationRootCertificates','mtcTrustAnchors','attestationTypes'])
        assert.deepEqual(live[key],metadata[key],'Profile metadata mismatch '+key);
    write(state+'policy.json',p);
    write(state+'expected.json',metadata);
    write(state+'live.json',live);
    process.stdout.write(native(p));
}
module.exports={capture,select,expected,native,provision};
if(require.main===module && process.argv[2]==='policy'){
    const p=requested();
    process.stdout.write(p.minPINLength+' '+Number(p.alwaysUv)+'\n');
}else if(require.main===module)prepare().catch(e=>{console.error(e);process.exitCode=1});
