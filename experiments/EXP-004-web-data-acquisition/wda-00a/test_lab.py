"""No network or model. The controlled process only writes a local example."""
import json
from pathlib import Path
import sys
import tempfile
import unittest
import threading

from collect import Monitor, agent_env, settings
from hook import observe
from lab import (C, CASES, Log, Stop, agy_item, answer, clean, codex_item, dump,
                 field, fp, jobs, prompt, safe_url, select, token_count, within)


def controlled(kind):
    with tempfile.TemporaryDirectory() as work:
        path = Path(work)/'STOP'
        mon = Monitor(.65 if kind=='timeout' else 4, path)
        log = Log()
        msg = {'type':'item.completed','item':{'type':'web_search','id':'x',
               'action':{'type':'search','query':'unit test'},'results':[]}}
        script = 'import time;print('+repr(dump(msg))+',flush=True);time.sleep(8)'
        with mon.run([sys.executable,'-I','-c',script],work,agent_env()) as p:
            def event(m):
                log.event(m)
                if kind=='cancel':
                    path.touch()
            mon.stream(p,event)
        return {'case_id':'D4' if kind=='timeout' else 'D5', 'status':mon.stop,
                'preserved':len(log.calls), 'terminal':log.terminal, 'exit':p.returncode}


def local():
    denied = safe_url(CASES['D2']['url'], ['debian.org','nist.gov','owen.ru','kamaz.ru','quotes.toscrape.com'])
    return [dict(case_id='D2',status='allowed' if denied else 'denied',requests=0),
            controlled('timeout'),controlled('cancel')]


class Cases(unittest.TestCase):
    def test_missing_empty_null(self):
        self.assertEqual([field(x,'results') for x in ({},{'results':None},{'results':[]})],
                         ['absent','null','empty'])

    def test_error_no_false_success(self):
        l=Log()
        l.event({'type':'turn.failed','error':{'message':'unauthorized'}})
        self.assertTrue(l.terminal)
        self.assertFalse(l.ok)
        l.agy({'event':'result','result':{'status':'ERROR','response':'text'}})
        self.assertFalse(l.ok)

    def test_dedup(self):
        l=Log()
        item={'type':'webSearch','action':{'type':'search','query':'a','queries':['a']},'id':42,'results':[]}
        for event in ('item/started','item/completed','item/completed'):
            l.event({'method':event,'params':{'item':item}})
        self.assertEqual((len(l.calls),l.repeat,l.calls['op1']['queries']),(1,1,['a']))

    def test_model_only(self):
        ans=dump(dict(status='found',urls=['https://example.org/x#h'],quote='',context='',locator=''))
        self.assertTrue(answer(ans)[1])
        self.assertEqual(select(dict(calls={},answer=ans)),[('https://example.org/x',('model',None))])
        self.assertFalse(answer('not json')[1])

    def test_caps(self):
        l=Log()
        with self.assertRaises(Stop):
            for i in range(C['item_limit']+1):
                l.register(i,codex_item({'results':[]}),True)

    def test_scope(self):
        self.assertTrue(within('https://www.debian.org','debian.org'))
        for u in ('https://x@debian.org','https://debian.org.bad','https://evildebian.org',
                  'http://debian.org','https://debian.org:45','https://debian.org/x?token=a',
                  'https://debian.org\\@bad','file:///test'):
            self.assertFalse(safe_url(u,['debian.org']))
        self.assertEqual(clean('HTTPS://EXAMPLE.ORG:443/a?x=1#frag'),'https://example.org/a?x=1')

    def test_hook(self):
        s={'step_index':3,'state':'DONE','tool_info':{'name':'search_web','parameters':{'query':'x'},
           'output':'https://example.org/'}}
        op=agy_item(s)
        self.assertEqual(op['queries'],['x'])
        self.assertEqual(observe({'stepIdx':3,'result':s['tool_info']['output']})['payload'],op['payload'])
        self.assertEqual(observe({})['state'],'absent')

    def test_prompt_blinding(self):
        for k in ['A1','A2','A3','A4','A5','B1']:
            self.assertNotIn('https://',prompt(k))
        self.assertEqual(CASES['A1']['query'],CASES['B1']['query'])
        self.assertNotIn('tools.web_search.allowed_domains',settings('A1'))
        self.assertEqual(settings('B1')['tools.web_search.allowed_domains'],['debian.org'])
        self.assertEqual(settings('D3')['web_search'],'disabled')
        self.assertEqual(len(set(jobs())),39)
        self.assertEqual(token_count(dict(input_tokens=4,cached_input_tokens=3,output_tokens=7)),11)

    def test_controls(self):
        a,b,c=local()
        self.assertEqual([a['status'],b['status'],c['status']],['denied','timeout','cancelled'])
        for x in (b,c):
            self.assertEqual(x['preserved'],1)
            self.assertFalse(x['terminal'])
            self.assertNotEqual(x['exit'],0)


if __name__=='__main__':
    unittest.main()
