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
        + functions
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
            "--virtual-time-budget=1000",
            "--dump-dom",
            html.as_uri(),
        ],
        text=True,
        timeout=30,
    )
    if 'data-test="passed"' not in dom:
        raise RuntimeError(dom.split("<body", 1)[-1][:160])
print("Credential dashboard DOM, filters, access changes and delayed polling passed")
