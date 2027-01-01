"""Exercise the shipped credential UI in a disposable, offline Chrome profile."""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parents[1]
source = (root / "pi-runner/src/control.rs").read_text()
page = source.split('const INDEX_HTML: &str = r#"', 1)[1].split("<script>", 1)[0]
functions = source[
    source.index("let credData = null;") : source.index("\npollStatus();\npollLogs();")
]
access = source[
    source.index("    const access = s.credential_management") : source.index(
        "    const isPortFwd"
    )
]
test = """
const check = (ok, label) => { if (!ok) throw Error(label); };
const el = id => document.getElementById(id);
const rows = () => document.querySelectorAll('.cred-row').length;
const result = data => ({status:200,ok:true,json:async()=>data});
async function run() {
  renderTrust({attestation_trust:{profile:'generated',leaf_sha256:'abcd',batch_mtc:true,enterprise_mtc:true,types:['basic_full']}});
  check(el('leafHash').textContent==='abcd' && el('batchTrust').textContent==='Verified','batch diagnostics');
  check(el('enterpriseTrust').textContent.includes('disabled'),'disabled enterprise');
  renderTrust({});
  check(el('attTypes').textContent==='Unverified' && el('issuerBinding').textContent.includes('Unknown'),'missing trust profile');
  renderTrust({attestation_trust:{pq_default:'packed',batch_mtc:false}});
  check(el('pqDefault').value==='packed' && el('pqMtc').disabled,'packed and unavailable MTC');
  renderTrust({attestation_trust:{pq_default:'none',batch_mtc:true}});
  check(el('pqDefault').value==='none' && !el('pqMtc').disabled,'saved PQ none');
  let posted;
  const active = {enterprise_enabled:true,enterprise_cert_bytes:100};
  const policy = {pq_default:'mtc',batch_mtc:true,enterprise_default:'none',enterprise_mtc:false};
  window.fetch = async (url,opts) => {
    check(opts.headers['X-Fidont-Attestation']==='update','intent');
    posted=[url,opts.method];return result({attestation_trust:policy,authenticator:active});
  };
  window.pollStatus = () => {};
  el('pqDefault').value='mtc';
  const saving = saveAttestation(el('pqDefault'));
  renderTrust({attestation_trust:{pq_default:'packed'}});
  await saving;
  check(el('pqDefault').value==='mtc' && posted.join(' ')==='/api/attestation/pq-default?format=mtc POST','save MTC');
  check(el('enterpriseEnabled').checked && el('enterpriseDefault').value==='none' && el('enterpriseMtc').disabled,'independent enterprise policy');
  renderAttestation(policy,{enterprise_cert_bytes:100,enterprise_enabled:false});
  check(el('enterpriseDefault').disabled && !el('enterpriseEnabled').disabled,'disabled enterprise');
  el('enterpriseEnabled').checked=true;
  await saveAttestation(el('enterpriseEnabled'));
  check(posted[0]==='/api/attestation/enterprise?enabled=true','enable enterprise');
  await saveAttestation(el('enterpriseDefault'));
  check(posted[0]==='/api/attestation/enterprise-default?format=none','enterprise format');
  const name = 'Łukasz 東京 <b>literal</b>';
  const rp = 'long.'.repeat(32) + 'example';
  const first = {id:'01',rp_id:rp,user_name:name,enabled:true,alg:-7,alg_name:'ES256'};
  const second = {...first,id:'02',user_name:'Alice',enabled:false,alg:-35,alg_name:'ES384'};
  const data = {total:2,enabled:1,disabled:1,capacity:8,access:'read-only',credentials:[first,second],revision:'a'};
  window.fetch = async () => result(data);
  credAccess = 'read-only';
  await pollCredentials(true);
  check(rows()===2 && el('credList').textContent.includes(rp),'long RP');
  check(el('credList').textContent.includes(name) && !el('credList').querySelector('b'),'unicode');
  check(!el('credList').querySelector('.btn-danger'),'read only');
  for (const [id,value] of [['credFilter','東京'],['credAlg','-35'],['credState','active']]) {
    el(id).value=value;
    renderCredentials();
    check(rows()===1,id);
    el(id).value='';
  }
  data.access='full';
  credAccess='full';
  renderCredentials();
  check(el('credList').querySelectorAll('.btn-danger').length===2,'full');
  window.confirm = () => true;
  const realPollLogs = window.pollLogs;
  window.pollStatus = window.pollLogs = () => {};
  for (const action of ['disable','enable','delete']) {
    const before = credData;
    const after = {...before, revision:action,
      credentials:action==='delete' ? [second] : [{...first,enabled:action==='enable'},second]};
    let delayedGet;
    window.fetch = (url,opts) => opts.method==='POST' ?
      Promise.resolve(result({changed:true,list:after})) : new Promise(resolve=>delayedGet=resolve);
    const older = pollCredentials(true);
    await credAction(first, action, document.createElement('button'), before.revision);
    check(credData===after, action+' immediate');
    window.fetch = async () => result(after);
    delayedGet(result(before));
    await older;
    check(credData===after,action+' delayed inventory');
    await new Promise(resolve=>setTimeout(resolve,20));
  }
  check(rows()===1 && !el('credList').textContent.includes(name),'deleted row stayed hidden');
  let finish;
  window.fetch = () => new Promise(resolve=>finish=resolve);
  const delayed = pollCredentials(true);
  setAccess({credential_management:'off'});
  finish(result(data));
  await delayed;
  check(rows()===0 && credData===null && el('credCard').hidden,'stale response');
  window.fetch = async () => result({...data,credentials:[second],total:1});
  setAccess({credential_management:'full'});
  await new Promise(resolve=>setTimeout(resolve,20));
  check(rows()===1 && !el('credList').textContent.includes(name),'refresh after deletion');
  check(el('batchSettings').contains(el('pqDefault')) && el('batchSettings').contains(el('selBatchKey')),'batch settings');
  check(el('enterpriseSettings').contains(el('enterpriseEnabled')) && el('enterpriseSettings').contains(el('enterpriseTrust')),'enterprise settings');
  check(el('metadataSettings').querySelectorAll('a').length===3 && Boolean(el('metadataSettings').querySelector('a[href="/api/metadata/u2f?download=1"]')),'metadata controls');
  {
    const faultOpts = Array.from(el('selSigFault').options).map(o => o.value).filter(v => v !== 'der');
    check(faultOpts.length > 0 && faultOpts.every(v => (v.endsWith('_once') || v.endsWith('_all')) && Boolean(SIG_FAULT_LABELS[v])),'fault dropdown options and labels');
    const faultReqs = [];
    window.fetch = async (url, opts) => {
      faultReqs.push([url, opts]);
      return result({ok:true});
    };
    const cases = [
      ['uv_false_once', '/api/signature-test?mode=once&fault=uv_false', 'INVALID (Negative Test)'],
      ['counter_rollback_once', '/api/signature-test?mode=once&fault=counter_rollback', 'SIGN COUNT TEST'],
      ['x509_expired_leaf_once', '/api/signature-test?mode=once&fault=x509_expired_leaf', 'NEGATIVE X.509 (Negative Test)'],
      ['assert_oversized_ed1_once', '/api/signature-test?mode=once&fault=assert_oversized_ed1', 'INTEROP TEST'],
      ['cose_ed25519_small_order_once', '/api/signature-test?mode=once&fault=cose_ed25519_small_order', 'WEAK/INVALID COSE KEY'],
      ['reg_cred_id_over_1023_once', '/api/signature-test?mode=once&fault=reg_cred_id_over_1023', 'INVALID (Negative Test)'],
    ];
    for (const [mode, expectedUrl, expectedWarn] of cases) {
      await setAssertionSigFault(mode);
      const [u, o] = faultReqs.pop();
      check(u===expectedUrl && o.method==='POST' && o.headers['X-FIDOnt-Test']==='signature','fault post '+mode);
      check(el('selSigFault').value===mode && !el('sigBanner').hidden && el('sigWarning').textContent===SIG_FAULT_LABELS[mode],'fault banner '+mode);
      check(el('sigFaultWarn').style.display==='inline-block' && el('sigFaultWarn').textContent===expectedWarn,'fault badge '+mode);
    }
    await setAssertionSigFault('der');
    const [du, do_] = faultReqs.pop();
    check(du==='/api/signature-test?mode=der' && do_.method==='POST' && do_.headers['X-FIDOnt-Test']==='signature','fault reset');
    check(el('selSigFault').value==='der' && el('sigBanner').hidden && el('sigFaultWarn').style.display==='none','fault reset ui');
  }
  check(el('btnConfMode').textContent.includes('external') && el('testPanel').textContent.includes('external test mode off'),'separate testing modes');
  let requests=[], downloads=[];
  const row={runner:'reference',id:'<b>info.hid</b>',status:'passed',ms:17};
  const final={state:'passed',mode:'regression',runner:'reference',bus:'hid',rows:[row],console:['[HID] <b>GetInfo</b>']};
  window.fetch=async(url,opts)=>{
    requests.push([url,opts]);
    if(opts.method==='POST')final.session=opts.headers['X-FIDOnt-Session'];
    return result(opts.method==='POST'?{state:'running',session:final.session}:final);
  };
  const ordinaryFetch=window.fetch;
  const negativeRequests=[];
  window.fetch=async(url,opts)=>{
    negativeRequests.push([url,opts]);
    return result({session:'a'.repeat(32),external:true,armed:'raw hid once',history:['<b>response</b>'],count:1});
  };
  showNegative();
  await negRefresh();
  check(!el('negativePanel').hidden && el('testPanel').hidden && el('authPanel').hidden,'negative navigation');
  check(negativeRequests.every(([url,o])=>url==='/api/negative'&&!o.method),'navigation never arms a fault');
  check(!el('negLive').hidden&&el('negAll').disabled&&el('negOne').disabled,'exclusive external session');
  check(!el('negHistory').querySelector('b')&&!el('negBanner').hidden,'redacted activity text');
  el('negFault').value='raw';negFields();
  check(!el('negRaw').hidden,'signature filters');
  el('negRP').value='example.test';el('negAlg').value='es256';el('negBus').value='ccid';
  await negPost('once');
  const [route,options]=negativeRequests.find(([,o])=>o.method==='POST');
  check(route==='/api/negative?raw&ccid&once&es256'&&options.headers['X-FIDOnt-RP']==='example.test'
      &&options.headers['X-FIDOnt-Test']==='negative','one-shot request');
  el('negFault').value='versions';negFields();
  check(el('negRaw').hidden,'hide irrelevant filters');
  await negPost('repeat');
  const last=negativeRequests.filter(([,o])=>o.method==='POST').pop();
  check(last[0]==='/api/negative?versions&ccid&repeat&any'&&!last[1].headers['X-FIDOnt-RP'],'clear stale filters');
  check(options.headers['X-FIDOnt-Session']==='a'.repeat(32),'session token');
  {
    const usbFetch=window.fetch;
    for(const fault of ['option','duplicate','descriptor','authdata']){
      el('negFault').value=fault;negFields();
      check(el('negOne').disabled&&el('negRaw').hidden,'external only');
      for(const bus of ['hid','ccid']){
        el('negBus').value=bus;
        await negPost('once');
        const [q,o]=negativeRequests.filter(([,o])=>o.method==='POST').pop();
        check(q==='/api/negative?'+fault+'&'+bus+'&once&any'&&!o.headers['X-FIDOnt-RP'],'external route '+fault);
      }
    }
    const originalSave=saveNegative;
    const downloads=[];
    saveNegative=(name,data)=>downloads.push([name,JSON.parse(JSON.stringify(data))]);
    window.fetch=async()=>result({session:'a'.repeat(32),external:true,history:['1 hid option'],events:[{id:1,state:'written',command:4,bus:'hid'}]});
    await negRefresh();
    el('negSample').value='usb-1';resetVerdict();saveVerdict();
    check(downloads.pop()[1].verdict==='unconfirmed','delivery is not client rejection');
    el('negVerdict').value='rejected';saveVerdict();
    check(!downloads.length,'reject missing reference');
    el('negEvidence').value='sample tool report #1';saveVerdict();
    const obs=downloads.pop()[1];
    check(obs.verdict==='rejected'&&obs.type==='external-manual'&&!obs.baselineAccepted&&!obs.recoveryAccepted,'manual observation');
    const base={schema:3,upv:[{major:1,minor:3}],protocolFamily:'fido2',other:{stable:true}};
    window.fetch=async(url,opts)=>{
      check(url==='/api/metadata'&&!opts.method,'metadata read only');
      return result(JSON.parse(JSON.stringify(base)));
    };
    for(const [key,value] of Object.entries({schema:'3',upv:[],protocolFamily:'uaf'})){
      el('negMeta').value=key;resetMeta();await prepareMeta();
      check(!el('negFiles').hidden,'profile prepared');
      saveMeta('clean');saveMeta('changed');saveMeta('clean');
      const [before,bad,after]=downloads.splice(0);
      check(JSON.stringify(before[1])===JSON.stringify(base)&&JSON.stringify(before)===JSON.stringify(after),'clean pair');
      check(JSON.stringify(bad[1])===JSON.stringify({...base,[key]:value}),'only '+key+' changed');
    }
    window.fetch=async()=>result({...base,upv:[]});await prepareMeta();
    check(el('negFiles').hidden&&!negPair,'no incompatible baseline');
    saveNegative=originalSave;window.fetch=usbFetch;
    el('negFault').value='versions';negFields();
  }
  window.fetch=()=>new Promise(resolve=>finish=resolve);
  const stale=negRefresh();
  window.fetch=async()=>{throw Error('offline')};
  await negRefresh();
  check(el('negStart').hidden&&el('negLive').hidden&&el('negAll').disabled,'unknown status');
  finish(result({session:'b'.repeat(32),external:true,history:[]}));
  await stale;
  check(el('negLive').hidden&&!negSession,'ignore late response');
  window.fetch=ordinaryFetch;
  showTests(true);
  await new Promise(resolve=>setTimeout(resolve,10));
  check(el('authPanel').hidden&&!el('testPanel').hidden,'test navigation');
  check(!el('testOptions').disabled,'ready');
  renderTests({state:'unavailable'});
  check(el('testOptions').disabled&&el('testDownloads').hidden,'no private payload');
  renderTests({state:'running',rows:[row,{...row,status:'pending'}]});
  check(el('testOptions').disabled&&el('testProgress').value===1&&el('testProgress').max===2,'progress');
  renderTests({state:'idle'});
  el('testRunner').value='reference';
  el('testBus').value='hid';
  window.confirm=()=>true;
  await runTests('regression');
  await new Promise(resolve=>setTimeout(resolve,10));
  const post=requests.find(x=>x[1].method==='POST');
  check(post[0]==='/api/conformance?mode=regression&runner=reference&bus=hid&profile=factory'&&post[1].headers['X-FIDOnt-Test']==='start','job choices');
  check(!el('testRows').querySelector('b')&&!el('testDownloads').hidden,'escaped result');
  URL.createObjectURL=b=>{downloads.push(b);return 'blob:test'};
  HTMLAnchorElement.prototype.click=()=>{};
  check(!el('testLog').querySelector('b') && el('testLog').textContent===final.console[0],'safe test console');
  downloadTests('html');downloadTests('json');downloadTests('txt');
  check((await downloads[2].text()).includes(final.console[0]),'text log download');
  check((await downloads[0].text()).includes('&lt;b&gt;info.hid'),'safe report');
  check(JSON.parse(await downloads[1].text()).rows[0].ms===17,'JSON report');
  check(el('testProfile').value==='factory','factory profile default');
  el('testProfile').value='current';
  describeTests();
  check(el('testScope').textContent.includes('isolated'),'profile scope');
  renderTests({state:'passed',profile:'current',configuration:{ep:true,enterprise:'none',pq:'packed',
    alwaysUv:false,minPINLength:6,credential:[-35],preview_sign:[],omitted:['PIN excluded']}});
  const summary=el('testSummary').textContent;
  check(summary.includes('Enterprise enabled (none)')&&summary.includes('PIN excluded')&&summary.includes('-35'),'profile result');
  for (const selected of ['rust','reference','both']) {
    el('testRunner').value=selected;
    el('testBus').value='hid';
    const before=requests.length;
    await runTests('full');
    await new Promise(resolve=>setTimeout(resolve,10));
    const starts=requests.slice(before).filter(([,opts])=>opts.method==='POST');
    check(starts.length===1 && starts[0][0]==='/api/conformance?mode=full&runner='+selected+'&bus=both&profile=current','full suite routing '+selected);
  }
  renderTests({state:'running',mode:'full',runner:'reference',bus:'both',rows:[row,{...row,status:'skipped'},{...row,status:'failed'}]});
  check(el('testProgress').value===3 && el('testSummary').textContent.includes('1 failed'),'full suite progress');
  const oldSession=final.session;
  window.fetch=async(url,opts)=>{
    if(opts.method==='POST')throw Error('lost connection');
    return result(final);
  };
  await runTests('regression');
  check(!testResult&&expectedSession!==oldSession&&el('testDownloads').hidden,'stale pass');
  retryUntil=Date.now()-1;
  await pollTests();
  check(el('testState').dataset.state==='interrupted','reconnect deadline');
  showTests(false);
  check(!el('authPanel').hidden,'return to console');
  window.pollLogs = realPollLogs;
  let logRequests=[];
  window.fetch=async url=>{
    logRequests.push(url);
    return result({stream:'new',next_seq:20,lines:[{seq:1,text:'new daemon'}]});
  };
  logStream='old';lastSeq=7;
  await pollLogs();await pollLogs();
  check(logRequests[1]==='/api/logs?since=0' && el('logBox').textContent==='new daemon','restarted log stream');
  configureRustTests();
  check(el('testRunner').options.length===1 && el('testRunner').value==='rust','public Rust only');
  check(!el('testFull') && el('testFullHelp').textContent.includes('Local Rust'),'public suite scope');
  document.body.dataset.test='passed';
}
run().catch(e=>document.body.dataset.error=String(e));
"""
chrome = (
    os.environ.get("CHROME")
    or shutil.which("google-chrome")
    or shutil.which("chromium")
    or "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
)
with tempfile.TemporaryDirectory() as tmp:
    html = Path(tmp) / "test.html"
    html.write_text(
        page
        + "<script>"
        + source[source.index("const testEl="):source.index("let lastSeq = 0;")]
        + source[source.index("let lastSeq = 0;"):source.index("let delayEdited")]
        + source[source.index("function colorizeLine"):source.index("async function pollStatus")]
        + source[source.index("async function pollLogs"):source.index("async function post(url)")]
        + functions
        + "\nfunction renderTrust(s) {const a={enterprise_enabled:false};\n"
        + source[source.index("    const trust = s.attestation_trust"):source.index("    if (s.packed_attestation?.batch_key)")]
        + "}\n"
        + "\nfunction setAccess(s) {\n"
        + access
        + "}\n"
        + test
        + "</script>"
    )
    dom = subprocess.check_output(
        [
            chrome,
            "--headless",
            "--no-first-run",
            "--disable-background-networking",
            "--user-data-dir=" + tmp,
            "--virtual-time-budget=10000",
            "--dump-dom",
            html.as_uri(),
        ],
        text=True,
        timeout=30,
    )
    if 'data-test="passed"' not in dom:
        raise RuntimeError(dom.split("<body", 1)[-1][:160])
print("Credential dashboard DOM, filters, access changes and delayed polling passed")
