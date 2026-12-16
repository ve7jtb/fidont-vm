import sys,socket,json,base64,time
a=sys.argv[1]
s=socket.socket(socket.AF_UNIX)
s.settimeout(24)
s.connect(a+'.ga')
f=s.makefile('rb')
def cmd(name,**kw):
 s.sendall((json.dumps({'execute':name,'arguments':kw})+'\n').encode())
 r=json.loads(f.readline())
 if 'error' in r:raise Exception(r['error'])
 return r['return']
cmd('guest-ping')
pid=cmd('guest-exec',path='/bin/bash',arg=['-c',sys.stdin.read()],**{'capture-output':True})['pid']
for i in range(480):
 r=cmd('guest-exec-status',pid=pid)
 if r['exited']:
  if r.get('out-truncated') or r.get('err-truncated'):raise RuntimeError("Truncated guest output")
  for key,stream in [('out-data',sys.stdout),('err-data',sys.stderr)]:stream.buffer.write(base64.b64decode(r.get(key,'')))
  sys.exit(r.get('exitcode',1))
 time.sleep(.25)
raise Exception('timeout')
