'use strict';
const assert = require('node:assert/strict');
const {select,expected,native} = require('./profiles.cjs');
const factory = require('../../metadata/fidont_mds3_metadata.json');
const original = structuredClone(factory);
const info = structuredClone(factory.authenticatorGetInfo);
const status = {
    authenticator:{factory_profile:"enterprise",factory_always_uv:false,factory_min_pin_length:6,enterprise_enabled:true,pin_set:true,min_pin_length:8,secret:'must-never-export'},
    algorithms:{
        credential:info.algorithms.map(({alg})=>({alg,enabled:alg!==-35})),
        preview_sign:[{alg:-7,enabled:false}]
    },
    attestation_trust:{pq_default:'none',enterprise_default:'mtc',private:'must-never-export'},
    packed_attestation:{mode:'external'}
};
info.options.ep=true;
info.options.clientPin=true;
info.options.alwaysUv=true;
info.options.makeCredUvNotRqd=false;
info.minPINLength=8;
info.forcePINChange=true;
info.encIdentifier='must-never-export';
info.algorithms=info.algorithms.filter(x=>x.alg!==-35);
const profile=select(status,info);
assert.equal(profile.resetMinimum,6);
assert.equal(profile.minPINLength,8);
for(const n of [3,64,4.5,null])assert.throws(()=>select({...status,authenticator:{...status.authenticator,factory_min_pin_length:n}},info));
assert.equal(native(profile,require('./profiles.cjs').provision(factory)),'1:1:8:1:-35');
assert(!JSON.stringify(profile).includes('must-never-export'));
assert.deepEqual(profile.preview_sign,[-7]);
const result=expected(factory,profile);
const claims=result.authenticatorGetInfo;
assert.equal(claims.options.clientPin,false);
assert.equal(claims.forcePINChange,false);
assert.equal(claims.options.ep,true);
assert.equal(claims.options.makeCredUvNotRqd,false);
assert.equal(claims.minPINLength,8);
assert(!claims.versions.includes('U2F_V2'));
assert.deepEqual(claims.algorithms,info.algorithms);
assert(!result.authenticationAlgorithms.includes('secp384r1_ecdsa_sha384_raw'));
assert.deepEqual(factory,original);
assert.throws(()=>select(status,{...info,options:{...info.options,ep:false}}));
assert.throws(()=>select(status,{...info,algorithms:[]}));
assert.throws(()=>select({...status,attestation_trust:{pq_default:'other'}},info));
assert.throws(()=>expected(factory,{...profile,credential:[-9999]}));
const rotated={...profile,ep:false,batch:['p256','p256']};
const md=expected(factory,rotated,undefined,()=> 'rotated');
assert.deepEqual(md.authenticatorGetInfo.attestationFormats,['mtc','packed']);
assert.deepEqual(md.attestationFormats,md.authenticatorGetInfo.attestationFormats);
assert.equal(md.attestationRootCertificates[1],'rotated');
assert(md.userVerificationDetails.every(group=>group.some(x=>x.caDesc?.minLength===8)));
assert.equal(native(rotated,{batch:true,enterprise:true}),'0:1:8:1:-35');
assert.equal(native(rotated,{batch:false,enterprise:true}),'0:1:8:0:-35');
assert(!expected(factory,rotated,{batch:false,enterprise:true},()=> 'rotated').mtcTrustAnchors);
console.log('Profile allowlist, drift, metadata isolation and provisioning passed');

const consumer=expected(factory,{...profile,factory:'consumer',ep:false});
assert(!('ep' in consumer.authenticatorGetInfo.options));
assert.deepEqual(consumer.authenticatorGetInfo.authenticatorConfigCommands,[2,3]);
assert.equal(consumer.mtcTrustAnchors.length,1);
assert.throws(()=>expected(factory,{...profile,factory:'consumer'}));

// RS1 is disabled even when the reviewed factory statement omits it.
const rs1Profile = {...profile,credential:[-65535,-35]};
assert.deepEqual(expected(factory,rs1Profile),result);
assert.throws(()=>expected(factory,{...profile,credential:[-65535,-9999]}));
assert(!factory.authenticatorGetInfo.algorithms.some(x=>x.alg===-65535));
assert.deepEqual(select({...status,algorithms:{...status.algorithms,
    credential:[{alg:-65535,enabled:false},...status.algorithms.credential]}},info).credential,rs1Profile.credential);
