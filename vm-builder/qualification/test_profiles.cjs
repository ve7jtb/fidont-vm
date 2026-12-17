'use strict';
const assert = require('node:assert/strict');
const {select,expected,native} = require('./profiles.cjs');
const factory = require('../../metadata/fidont_mds3_metadata.json');
const original = structuredClone(factory);
const info = structuredClone(factory.authenticatorGetInfo);
const status = {
    authenticator:{enterprise_enabled:true,pin_set:true,min_pin_length:8,secret:'must-never-export'},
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
assert.equal(native(profile),'1:1:8:1:-35');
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
assert.deepEqual(expected(factory,{...profile,ep:false,batch:['p256','p256']}).authenticatorGetInfo.attestationFormats,['packed']);
console.log('Profile allowlist, drift, metadata isolation and negative controls passed');
