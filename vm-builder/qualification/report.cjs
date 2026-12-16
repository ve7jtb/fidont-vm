// Export a self-contained, read-only results view. No daemon or network required.
const fs=require('node:fs');
const crypto=require('node:crypto');
const assert=require('node:assert/strict');
const dir='/run/fidont-qualification/';
const read=name=>JSON.parse(fs.readFileSync(name));
const digest=name=>crypto.createHash('sha256').update(fs.readFileSync(name)).digest('hex');
const build=read('build.json');
const session=process.env.FIDONT_SESSION;
const mode=process.argv[2];
const success=process.argv[3]==='0';
const result={session,payload:digest('build.json'),cleanup:success,preserved:success};
const data={session,mode,build,status:success?'passed':'failed',completed:new Date().toISOString(),reports:{}};
if(success) result.teardown=digest(dir+'cleanup.log');
if(success) result.usb=digest(dir+'usb.log');
if(success) result.preflight=digest(dir+'preflight.json');
const names=['rust','reference'];
if(mode==='regression')names.push('rust-life','reference-life','original');
let rows='';
const esc=s=>String(s).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;');
for(const name of names){
    const file=dir+name+'.json';
    let r;
    try {r=read(file);}catch{}
    if(success)assert(r?.ok===true && r.session===session);
    if(!r||r.session!==session){rows+='<tr><td>'+name+'</td><td>Incomplete</td></tr>';continue;}
    result[name]=digest(file);
    data.reports[name]=r;
    const cases=r.groups?r.groups.flatMap(g=>g.results.map(id=>g.name+' '+id)):r.cases;
    rows+='<tr><td>'+name+'</td><td>'+(r.ok?'Passed':'Failed')+'</td><td>'+cases.length+'</td><td>'+esc(cases.join(', '))+'</td><td>'+esc(r.elapsed_ms.join(', '))+'</td></tr>';
}
data.pcsc=fs.existsSync(dir+'pcsc.log') && fs.readFileSync(dir+'pcsc.log','utf8').includes('AuthenticatorGetInfo OK')?'passed':'not run';
Object.assign(result,{mode,completed:data.completed,pcsc:data.pcsc,
    pcsc_sha256:data.pcsc==='passed'?digest(dir+'pcsc.log'):null});
data.receipt=result;
const encoded=Buffer.from(JSON.stringify(data,null,2)).toString('base64');
const meta=data.reports.reference?.metadata;
fs.writeFileSync(dir+'report.html',`<!doctype html><meta charset="utf-8"><title>FIDOnt USB qualification</title>
<style>body{font:16px system-ui;max-width:1060px;margin:5% auto;color:#183341}td,th{border-bottom:1px solid #ddd;text-align:left;padding:12px}h1{color:${success?'#096550':'#ad3120'}}</style>
<h1>Simulated USB · ${data.status}</h1><p>${esc(build.arch)} · ${esc(mode)} · ${data.completed}</p>
<p>FIDOnt ${esc(build.fidont_commit)}<br>Conformance ${esc(build.reference)}</p>
<table><tr><th>Runner</th><th>Result</th><th>Cases</th><th>HID and CCID checks</th><th>Time per case (ms)</th></tr>${rows}</table>
<p>Metadata · ${meta?.passed||0} passed · ${meta?.pending.length||0} pending · ${meta?.failed.length||0} failed</p>
<p>Optional PC/SC GetInfo · ${data.pcsc}</p>
<p>Cleanup and state preservation · ${success?'verified':'qualification incomplete'}</p>
<a download="qualification.json" href="data:application/json;base64,${encoded}">Download JSON report</a>`);
if(success)fs.writeFileSync(dir+'result.json',JSON.stringify({...result,dashboard:digest(dir+'report.html')})+'\n');
