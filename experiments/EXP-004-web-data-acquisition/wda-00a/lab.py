"""Shared inputs, event reduction and frozen schedule. No network on import."""
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parent
REF = ROOT.parents[1] / 'EXP-003-web-knowledge-acquisition' / 'wka-00'
LOCAL = ROOT / '.local'
REPORTS = ROOT.parent / 'reports'


def read(path):
    return path.read_text(encoding='utf-8-sig')


def js(path):
    return json.loads(read(path))


def lines(path):
    return [json.loads(line) for line in read(path).splitlines() if line.strip()]


def dump(v):
    return json.dumps(v, sort_keys=True, ensure_ascii=False, separators=(',', ':'))


def write(path, s):
    path.write_bytes(s.encode())


def now():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds')


def sha(b):
    return hashlib.sha256(b if isinstance(b, bytes) else b.encode()).hexdigest()


def fp(s):
    if not isinstance(s, str):
        s = dump(s)
    return dict(bytes=len(s.encode()), sha256=sha(s))


C = js(ROOT / 'config.json')
P = js(ROOT / 'prompts.json')
CASES = {v['id']: v for v in lines(ROOT / 'cases.jsonl')}
SCHEMA = js(ROOT / 'answer.schema.json')


def prompt(case):
    t = CASES[case]
    if 'control' in t and t['control'] != 'disabled':
        return None
    if 'query' in t:
        extra = [P['domain'].format(**t)] if t.get('domain') else []
        parts = [*extra, P['query'], t['query']]
    else:
        parts = [P['read'], t['url'], t['question']]
    return '\n'.join([P['common'], *parts])


def jobs():
    # S4 observes S3. It has neither a separate process nor its own search.
    for i, case in enumerate(C['cases']):
        rep = C['cases'][:i].count(case) + 1
        slots = ['S1', 'S2'] if case == 'D3' else ['S1', 'S2', 'S3']
        if case in C['schema_pair'] and rep == 1:
            slots.append('S5')
        if i % 2:
            slots.reverse()
        for system in slots:
            yield f'{case}-{rep}-{system}', case, rep, system


def clean(url):
    """Normalize only scheme, host, default port, fragment and empty path."""
    try:
        if not isinstance(url, str) or re.search(r'[\s\\\x00-\x1f\x7f]', url):
            return None
        u = urlsplit(url)
        if u.scheme not in ('http', 'https') or u.username is not None or not u.hostname:
            return None
        host = u.hostname.encode('idna').decode('ascii').lower()
        if not re.fullmatch(r'[a-z0-9.-]+', host) or '..' in host:
            return None
        if u.port not in (None, 443 if u.scheme == 'https' else 80):
            return None
        return urlunsplit((u.scheme, host, u.path or '/', u.query, ''))
    except (UnicodeError, ValueError):
        return None


def within(url, domain):
    host = urlsplit(clean(url) or '').hostname
    return bool(host and (host == domain or host.endswith('.' + domain)))


def urls(text):
    return list(dict.fromkeys(y for x in re.findall(r'https?://[^\s<>"\]\[()]+', text)
                              if (y := clean(x.rstrip(".,;:!?'*")))))


def field(obj, name):
    if name not in obj:
        return 'absent'
    if obj[name] is None:
        return 'null'
    if obj[name] in ([], ''):
        return 'empty'
    return 'present'


def codex_item(item):
    a = item.get('action') or {}
    action = {'openPage':'open', 'open_page':'open', 'findInPage':'find',
              'find_in_page':'find', 'search':'search'}.get(a.get('type'), 'other')
    queries = list(a.get('queries') or [])
    if action == 'search' and not queries:
        q = a.get('query') or item.get('query')
        queries = [q] if q else []
    out = dict(action=action, queries=queries, target=a.get('url'), pattern=a.get('pattern'),
               keys=sorted(item), state=field(item,'results'), done=True, results=[],
               payload=fp(item['results']) if 'results' in item else None)
    for row in item.get('results') or []:
        if not isinstance(row, dict):
            out['results'].append(dict(keys=[], payload=fp(row)))
            continue
        text = next((row[k] for k in ('snippet','text','content') if isinstance(row.get(k),str)), '')
        out['results'].append(dict(url=clean(row.get('url')), keys=sorted(row),
                                   kind=row.get('type'), text=text,
                                   error=row.get('title') == 'Internal Error',
                                   title=fp(row['title']) if 'title' in row else None))
    return out


def agy_item(step):
    tool = step.get('tool_info') or {}
    name = tool.get('name') or step.get('tool_name')
    args = tool.get('parameters') or {}
    if isinstance(args, str):
        try:
            args = json.loads(args)
        except ValueError:
            args = {}
    p = {k.lower(): v for k,v in args.items()} if isinstance(args,dict) else {}
    content = tool.get('output', '')
    s = content if isinstance(content,str) else dump(content)
    return dict(action={'search_web':'search', 'read_url_content':'open'}.get(name, 'other'),
                name=name, keys=sorted(tool), state=field(tool, 'output'),
                parameter_keys=sorted(p), domain=p.get('domain'), target=p.get('url'),
                queries=[p['query']] if p.get('query') else [], done=step.get('state') == 'DONE',
                step=step.get('step_index'), error=fp(tool['error']) if tool.get('error') else None,
                payload=fp(content) if 'output' in tool else None, text=s,
                results=[{'url':url,'keys':['output']} for url in urls(s)])


class Log:
    """One operation per id, preserving begin vs end. No session/transcript data."""
    def __init__(self):
        self.calls, self.begins, self.ids = {}, {}, {}
        self.answer, self.usage, self.init = '', None, {}
        self.repeat = 0
        self.errors, self.quota = [], []
        self.terminal = self.ok = False
        self.structured = None

    def register(self, key, op, end):
        if key is None:
            raise Stop('missing_call_id')
        alias = self.ids.setdefault(key, 'op'+str(len(self.ids)+1))
        if not end:
            self.begins[alias] = op['state']
        if alias in self.calls and self.calls[alias]['done']:
            if end:
                self.repeat += 1
            return
        op['done'] = end
        self.calls[alias] = op
        if len(self.calls)>C['item_limit'] or sum(len(x['queries']) for x in self.calls.values())>C['query_limit']:
            raise Stop('call_limit')

    def event(self, msg):
        kind = msg.get('type') or msg.get('method')
        p = msg.get('params', msg)
        if kind in ('item.started','item.completed','item/started','item/completed'):
            item = p['item']
            t = item['type']
            if t in ('web_search','webSearch'):
                self.register(item.get('id'), codex_item(item), kind.endswith('completed'))
            elif t in ('agent_message','agentMessage') and kind.endswith('completed'):
                self.answer = item.get('text','')
            elif t == 'error':
                self.errors.append(error_kind(item))
            elif t not in ('agent_message','agentMessage','reasoning','userMessage','user_message',
                           'plan','contextCompaction','todo_list'):
                raise Stop('unexpected_tool')
        elif kind == 'thread/tokenUsage/updated':
            self.usage = p['tokenUsage']['total']
        elif kind == 'account/rateLimits/updated':
            self.quota.append(windows(p['rateLimits']))
        elif kind in ('turn.completed','turn.failed','turn/completed','turn/finished'):
            self.terminal = True
            self.ok = (p.get('turn') or {}).get('status') == 'completed' or kind == 'turn.completed'
            self.usage = p.get('usage') or self.usage
            if not self.ok:
                self.errors.append(error_kind(p))
        elif kind == 'error':
            self.errors.append(error_kind(p))
        elif kind == 'model/rerouted':
            raise Stop('rerouted')

    def agy(self, msg):
        k = msg.get('event')
        if k == 'init':
            info = msg['init']
            tools = info.get('tools',[])
            self.init = dict(search='search_web' in tools, read='read_url_content' in tools,
                             mcp=sum(str(x).startswith('mcp') for x in tools),
                             model=info.get('model'), permission=info.get('permission_mode'))
            if self.init['mcp'] or self.init['permission'] == 'always-proceed':
                raise Stop('isolation')
            if self.init['model'] and self.init['model']!=C['agy_model']:
                raise Stop('rerouted')
        elif k == 'step_update':
            s = msg['step_update']
            if s.get('step_type') == 'tool':
                op = agy_item(s)
                self.register(s.get('step_index'), op, op['done'])
                if op['name'] and op['name'] not in ('search_web','read_url_content','ask_permission'):
                    raise Stop('unexpected_tool')
        elif k == 'result':
            r = msg.get('result') or {}
            self.terminal = True
            if not isinstance(r,dict):
                raise Stop('result_shape')
            self.ok = not r.get('is_error') and not r.get('error') and r.get('status','SUCCESS') == 'SUCCESS'
            self.structured = field(r, 'structured_output')
            v = r.get('structured_output') or r.get('response') or r.get('text') or r.get('result') or ''
            self.answer = v if isinstance(v,str) else dump(v)
            self.usage = r.get('usage')
            self.init['result_keys'] = sorted(r)
            if not self.ok:
                self.errors.append(error_kind(r))
        elif k == 'error':
            self.errors.append(error_kind(msg))


def windows(rl):
    return {k:{n:v.get(n) for n in ('windowDurationMins','usedPercent')}
            for k,v in rl.items() if k in ('primary','secondary') and isinstance(v,dict)}


def error_kind(value):
    s = str(value).lower()
    return next((x for x in ('quota','rate limit','usage_limit','credits','permission','denied',
                               'unauthorized','sandbox','timeout','schema','model','connection','stream',
                               'not supported','not available','not found','invalid','error') if x in s), 'unknown')


class Stop(Exception):
    pass


def token_count(d):
    d = d or {}
    pair = [d.get(a, d.get(b)) for a,b in [('inputTokens','input_tokens'),('outputTokens','output_tokens')]]
    return sum(pair) if all(isinstance(x,int) for x in pair) else d.get('total_tokens',d.get('totalTokens'))


def safe_url(url, domains):
    y = clean(url)
    if not y or not y.startswith('https://') or not any(within(y,d) for d in domains):
        return False
    u = urlsplit(y)
    return not (u.query or re.search(r'(?i)%00|%40|@|[;\\]|(?:^|/)logout|/login|/private/|/account/', u.path))


def answer(s):
    import jsonschema
    t = re.sub(r'^\x60{3}(?:json)?\s*|\s*\x60{3}$','',s.strip())
    try:
        obj=json.loads(t)
        jsonschema.validate(obj, SCHEMA)
        return obj, True
    except (ValueError,jsonschema.ValidationError):
        return dict(status='invalid',urls=urls(s),quote='',context='',locator=''), False


def select(row):
    # Retain order of observations only. Do not label prose links as ranked results.
    links={}
    for key,op in row['calls'].items():
        if op['action'] != 'search' or not op['done'] or op.get('error'):
            continue
        for i,x in enumerate(op['results'],1):
            u = x.get('url')
            if u and not x.get('error'):
                links.setdefault(u, (key,i))
    result,valid = answer(row.get('answer',''))
    for s in result['urls']:
        if u:=clean(s):
            links.setdefault(u, ('model',None))
    return list(links.items())[:C['K']]
