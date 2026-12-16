"""Run exactly one frozen queue. Prior attempts cannot be overwritten."""
from pathlib import Path
import json
import argparse
import contextlib
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time

import psutil
from lab import (ROOT, REF, LOCAL, C, CASES, SCHEMA, Log, Stop, dump, js, jobs,
                 lines, now, prompt, sha, token_count, windows, write, error_kind)

sys.path.insert(0, str(REF))
import client  # maintained WKA stdio transport, no import-time RPC
sys.path.pop(0)
RUNS = LOCAL/'runs'
FREEZE = ROOT/'inputs.json'
CODE = ('cases.jsonl','prompts.json','oracle.json','answer.schema.json','config.json',
        'lab.py','hook.py','collect.py','test_lab.py','PROTOCOL.md')


def manifest():
    return dict(files={n:sha((ROOT/n).read_bytes()) for n in CODE},
                wka={n:sha((REF/n).read_text('utf-8-sig')) for n in ('client.py','sources.json','interface.json')},
                prompts={c:sha(prompt(c)) for c in CASES if prompt(c)},
                order=[j[0] for j in jobs()])


def check(ok, cause):
    if not ok:
        raise Stop(cause)


def settings(case):
    cfg = client.config('disabled' if case=='D3' else 'live', 'H', False)
    cfg['model'], cfg['model_reasoning_effort'] = C['model'], C['effort']
    cfg.pop('tools.web_search.allowed_domains')
    if case == 'B1' or case.startswith('C'):
        cfg['tools.web_search.allowed_domains'] = [
            {'B1':'debian.org','C1':'www.debian.org','C2':'nvlpubs.nist.gov','C3':'quotes.toscrape.com'}[case]]
    return cfg


def guard(rpc, cwd, cfg, tid=None):
    v = client.inspect(rpc,cwd,tid)
    check(v['auth']=='chatgpt' and v['provider']=='openai', 'account')
    check(not any(v[k] for k in ('enabled','unlisted','configured_mcp','unexpected_mcp','tools')), 'isolation')
    check(v['local_host'] and v['standalone'] is False, 'configuration')
    check(v['mode']==cfg['web_search'] and v['model']==C['model'] and v['effort']==C['effort'], 'configuration')
    check((v['domain'] or {}).get('allowed_domains') == cfg.get('tools.web_search.allowed_domains'), 'domain')
    return v


def agy_guard(cwd):
    home = Path.home()/'.gemini'
    check(not (home/'config/hooks.json').exists(), 'global_hooks')
    for f in (home/'antigravity-cli/settings.json',home/'config/config.json'):
        s = js(f) if f.exists() else {}
        check(not s.get('useG1Credits') and not s.get('userSettings',{}).get('useG1Credits'), 'credits')
    for group, expect in (('mcp','No MCP servers configured.'),('plugin','No plugins installed.')):
        out = subprocess.run(['agy',group,'list'], cwd=cwd, capture_output=True, timeout=15)
        check(out.returncode==0 and (out.stdout+out.stderr).decode().strip()==expect, 'isolation')


class Monitor:
    def __init__(self, seconds, stopfile):
        self.began = time.monotonic()
        self.seconds, self.stopfile = seconds, stopfile
        self.finished = threading.Event()
        self.stop, self.proc, self.rss, self.io = None, None, 0, 0
        self.cpu, self.record = 0, {}

    def tick(self):
        while not self.finished.wait(.075):
            try:
                root = psutil.Process(self.proc.pid)
                procs = root.children(recursive=True)+[root]
                rss = 0
                for proc in procs:
                    with contextlib.suppress(psutil.Error):
                        rss += proc.memory_info().rss
                        t = proc.cpu_times()
                        self.record[proc.pid] = t.user+t.system
                self.cpu = sum(self.record.values())
                self.rss = max(self.rss,rss)
            except psutil.Error:
                procs = []
            if self.stopfile.exists():
                self.stop = 'cancelled'
            elif time.monotonic()-self.began >= self.seconds:
                self.stop = 'timeout'
            elif self.io > C['output_bytes']:
                self.stop = 'output_limit'
            if self.stop:
                for proc in procs:
                    with contextlib.suppress(psutil.Error):
                        proc.kill()
                if self.proc.poll() is None:
                    self.proc.kill()
                return

    @contextlib.contextmanager
    def run(self, argv, cwd, env):
        p = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, encoding='utf-8', errors='replace',
                             creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        self.proc = p
        self.diagnostics = set()

        def stderr():
            for line in p.stderr:
                self.io += len(line.encode())
                self.diagnostics.add(error_kind(line))

        watcher = threading.Thread(target=self.tick,daemon=True)
        err = threading.Thread(target=stderr,daemon=True)
        watcher.start()
        err.start()
        try:
            yield p
        finally:
            if p.poll() is None:
                with contextlib.suppress(psutil.Error):
                    for child in psutil.Process(p.pid).children(recursive=True):
                        with contextlib.suppress(psutil.Error):
                            child.kill()
                p.kill()
            p.wait()
            self.finished.set()
            watcher.join(2)
            err.join(2)
            for stream in (p.stdout,p.stderr,p.stdin):
                stream.close()

    def stream(self, p, consume):
        for line in p.stdout:
            self.io += len(line.encode())
            check(self.io<=C['output_bytes'], 'output_limit')
            consume(json.loads(line))
        return p.wait()


def agent_env():
    return {k:v for k,v in client.environment().items()
            if not k.upper().startswith(('CODEX_', 'OPENAI_', 'GOOGLE_', 'GEMINI_', 'ANTHROPIC_'))
            and not k.upper().endswith(('_API_KEY','_TOKEN','_SECRET','_PASSWORD'))}


def observe(cwd):
    work = Path(cwd)/'.agents'
    work.mkdir()
    script = work/'hook.py'
    shutil.copyfile(ROOT/'hook.py',script)
    cmd = subprocess.list2cmdline([sys.executable,'-I','-B',str(script)])
    write(work/'hooks.json',dump({'wda-observe':{'PostToolUse':[
        {'matcher':'^(search_web|read_url_content)$','hooks':[{'type':'command','command':cmd,'timeout':5}]}]}}))


def live(cwd, case, system, log, row, mon):
    text = prompt(case)
    check(len(text.encode())<=C['prompt_bytes'],'prompt_limit')
    if system in ('S3','S5'):
        agy_guard(cwd)
        observe(cwd)
        argv = ['agy','--settings',dump({'useG1Credits':False}),'--sandbox','--disable-slash-commands','--model',C['agy_model'],
                '--output-format','stream-json','--print-timeout','75s',
                '--log-file',str(Path(cwd)/'cli.log')]
        if system=='S5':
            argv += ['--json-schema',dump(SCHEMA)]
        argv += ['-p',text]
        row['requested'] = now()
        with mon.run(argv,cwd,agent_env()) as proc:
            proc.stdin.close()
            row['exit'] = mon.stream(proc,log.agy)
        return
    cfg = settings(case)
    if system=='S1':
        argv = [client.BIN,'exec','--skip-git-repo-check','--ephemeral','--ignore-user-config',
                '--sandbox','read-only','--json',*client.flags(cfg,True),'-']
        row['requested'] = now()
        with mon.run(argv,cwd,agent_env()) as proc:
            proc.stdin.buffer.write(text.encode())
            proc.stdin.close()
            row['exit'] = mon.stream(proc,log.event)
        return
    with mon.run([client.BIN,'app-server','--stdio',*client.flags(cfg)],cwd,agent_env()) as proc:
        rpc = client.RPC(proc,experimental=True)

        def receive(m):
            mon.io += len(dump(m).encode())
            check(mon.io<=C['output_bytes'], 'output_limit')
            log.event(m)

        rpc.event = receive
        row['guard'] = guard(rpc,cwd,cfg)
        th = rpc.call('thread/start',{'model':C['model'],'modelProvider':'openai','cwd':cwd,
                      'ephemeral':True,'approvalPolicy':'never','sandbox':'read-only'})
        tid = th['thread']['id']
        check(th['sandbox']['type']=='readOnly' and th['approvalPolicy']=='never' and
              th['model']==C['model'] and th['modelProvider']=='openai','isolation')
        row['guard'] = guard(rpc,cwd,cfg,tid)
        row['requested'] = now()
        rpc.call('turn/start',{'threadId':tid,'model':C['model'],'effort':C['effort'],
                               'input':[{'type':'text','text':text}]})
        while not log.terminal:
            rpc.receive()


def agy_quota():
    try:
        data = subprocess.run(['agy','usage','--json'],capture_output=True,timeout=35,check=True)
        groups = json.loads(data.stdout)['command']['data']['groups']
        return dict(time=now(), gemini=[r.get('remaining_fraction') for g in groups
                    if g.get('name')=='Gemini Models' for r in g['buckets']])
    except Exception as ex:
        return dict(time=now(),gemini=None,reason=type(ex).__name__)


def quota():
    with tempfile.TemporaryDirectory(prefix='wda-check-') as cwd:
        cfg = settings('A1')
        with client.process(['app-server','--stdio',*client.flags(cfg)],cwd) as proc:
            rpc = client.RPC(proc,True)
            check(guard(rpc,cwd,cfg)['auth']=='chatgpt','account')
            rl = rpc.call('account/rateLimits/read',{})['rateLimits']
            check(not (rl.get('credits') or {}).get('hasCredits'), 'credits')
            return dict(time=now(), plan=rl.get('planType'), windows=windows(rl), agy=agy_quota())


def trial(job, freeze):
    run, case, rep, system = job
    row = dict(run_id=run, case_id=case, rep=rep, system=system, freeze=freeze,
               started=now(), prompt_sha256=sha(prompt(case)), exit=None)
    log = Log()
    mon = Monitor(C['max_seconds'],LOCAL/'STOP')
    with tempfile.TemporaryDirectory(prefix='wda-pair-',ignore_cleanup_errors=True) as cwd:
        try:
            live(cwd,case,system,log,row,mon)
            status = ('ok' if log.ok and row['exit'] in (None,0) else 'error' if log.terminal else 'incomplete')
        except Stop as ex:
            status = str(ex)
        except KeyboardInterrupt:
            status = 'cancelled'
        except Exception as ex:
            status = type(ex).__name__
            log.errors.append(error_kind(str(ex)))
        hooks = Path(cwd)/'.agents/observer.jsonl'
        row['hooks'] = lines(hooks) if hooks.exists() else []
    row.update(ended=now(), status=mon.stop or status, elapsed=round(time.monotonic()-mon.began,3),
               cpu_s=round(mon.cpu,3), peak_rss=mon.rss, stream_bytes=mon.io,
               diagnostics=sorted(getattr(mon,'diagnostics',set())), errors=log.errors,
               calls=log.calls, begins=log.begins, repeated=log.repeat, init=log.init,
               answer=log.answer, structured=log.structured, usage=log.usage,
               tokens=token_count(log.usage), quota=log.quota, terminal=log.terminal)
    return row


def queue(limit):
    check(manifest()==js(FREEZE),'freeze_mismatch')
    frozen = subprocess.check_output(['git','log','-1','--format=%H','--','inputs.json'],cwd=ROOT,text=True).strip()
    check(frozen and subprocess.check_output(['git','show',frozen+':'+
          (ROOT.relative_to(ROOT.parents[2])/'inputs.json').as_posix()],cwd=ROOT)==FREEZE.read_bytes(),'uncommitted')
    for name, version in [('codex',C['codex']),('agy',C['agy'])]:
        check(subprocess.check_output([name,'--version'],text=True,timeout=10).strip().split()[-1]==version,'version')
    RUNS.mkdir(exist_ok=True,parents=True)
    start = LOCAL/'before.json'
    if not start.exists():
        write(start,dump(quota()))
    previous = []
    n = 0
    for job in jobs():
        path = RUNS/(job[0]+'.json')
        if path.exists():
            previous.append(js(path))
            continue
        if n>=limit or (LOCAL/'STOP').exists():
            break
        if len(previous)>=C['run_limit'] or sum(r['elapsed'] for r in previous)>=C['elapsed_limit_s']:
            break
        if sum(r['tokens'] if r['tokens'] is not None else 32000 for r in previous)>=C['token_stop']:
            break
        family = 'codex' if job[3] in ('S1','S2') else 'agy'
        peers = [r for r in previous if r['family']==family]
        reason = None
        if any(r['status'] in ('isolation','credits','unexpected_tool','account','rerouted') or
               set(r['errors']) & {'quota','rate limit','usage_limit','credits','unauthorized'} for r in peers):
            reason = 'provider_stop'
        if len(peers)>=2 and all(r['status'] not in ('ok','skipped') for r in peers[-2:]):
            reason = 'two_failures'
        if any(r['status']=='skipped' for r in peers):
            reason = 'provider_stop'
        if reason:
            row = dict(run_id=job[0],case_id=job[1],rep=job[2],system=job[3],status='skipped',
                       reason=reason,elapsed=0,tokens=0,freeze=frozen,errors=[],calls={},started=now())
        else:
            name = 'agy' if family=='agy' else 'codex'
            check(subprocess.check_output([name,'--version'],text=True,timeout=10).strip().split()[-1]==C[name],'version')
            claim = path.with_suffix('.started')
            with claim.open('x') as file:
                file.write(now())
            row = trial(job,frozen)
            n += 1
        row['family'] = family
        with path.open('xb') as out:
            out.write(dump(row).encode())
        previous.append(row)
        print(row['run_id'],row['status'],len(row['calls']),row['tokens'],row['elapsed'],
              row.get('errors'),row.get('diagnostics'),flush=True)
        if row['status']=='cancelled':
            break
    if len(previous)==len(list(jobs())) and not (LOCAL/'after.json').exists():
        write(LOCAL/'after.json',dump(quota()))


if __name__=='__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--freeze',action='store_true')
    parser.add_argument('--live',type=int,default=0)
    opt = parser.parse_args()
    if opt.freeze:
        write(FREEZE,json.dumps(manifest(),indent=2,ensure_ascii=False)+'\n')
    elif opt.live>0:
        queue(opt.live)
