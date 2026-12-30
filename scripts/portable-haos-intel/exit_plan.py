#!/usr/bin/env python3
"""Which exit a selector of the Mac Intel gateway uses.

The decision is made by `bez-plan`, the program with the shared Rust rules of
the clients and of Home Assistant. This file only words the question and reads
the answer: a second copy of the rule would drift away from the first one.
"""
import json
import subprocess

DENY_COUNTRIES=['RU']


class NoHealthyExit(RuntimeError):pass


def question(selector,saved,answers,tiers,now_ms,blocked=None):
    """The request for one selector. Pure.

    `answers` maps an exit to its (milliseconds, country); None for no answer.
    With `blocked` the selector carries traffic that needs an admitted country.
    """
    tier={name:index for index,names in enumerate(tiers) for name in names}
    rows=[{'id':name,'ok':answer is not None,'checked_at_ms':now_ms,'tier':tier[name],
           'latency_ms':max(1,round(answer[0])) if answer else None,
           'country':answer[1] if answer else None}
          for name,answer in answers.items()]
    policy={'sticky':True}
    if blocked:policy['guard']={'deny_countries':DENY_COUNTRIES,'blocked':blocked}
    return {'schema_version':1,'family':'regional','now_ms':now_ms,'context':selector,
            'current':saved.get('name'),'state':saved.get('state'),'candidates':rows,'policy':policy}


def remembered(asked,plan):
    """What to keep after the answer: the exit in use and the planner's state. Pure."""
    if plan.get('family')!='regional' or plan.get('action') not in ('hold','select'):
        raise ValueError('UNEXPECTED_PLAN')
    allowed={row['id'] for row in asked['candidates']}
    guard=asked['policy'].get('guard')
    if guard:allowed.add(guard['blocked'])
    name=plan['target'] if plan['action']=='select' else asked['current']
    if name not in allowed or (not guard and not any(row['ok'] for row in asked['candidates'])):
        raise NoHealthyExit('NO_HEALTHY_PANEL_EXIT')
    return {'name':name,'state':plan['state']}


def ask(binary,request):
    done=subprocess.run([str(binary),'infrastructure-plan','--json'],input=json.dumps(request).encode(),
                        stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5,check=True)
    return json.loads(done.stdout)


def next_exit(binary,selector,saved,answers,tiers,now_ms,blocked=None):
    asked=question(selector,saved,answers,tiers,now_ms,blocked)
    return remembered(asked,ask(binary,asked))
