"""The Mac Intel gateway asks the shared planner, and it answers as the old rule did."""
import os
from pathlib import Path
import random
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT/'scripts/portable-haos-intel'))
import exit_plan
import policy_sync
import render_configs

PLANNER=os.environ.get('BEZ_PLAN_BIN','')
MINUTE=60_000
GUARDED=render_configs.GUARDED_TIERS
BLOCKED=render_configs.BLOCKED


def former_choice(before,delays,tiers):
    """The rule that this gateway had in Python until the shared planner."""
    usable=next((found for tier in tiers if (found:=[x for x in tier if delays.get(x)])),None)
    if not usable:return None
    best=min(usable,key=lambda name:(delays[name],name))
    name=(before or {}).get('name')
    if name not in usable:return {'name':best,'worse':0}
    slow=delays[name]>=3*delays[best] and delays[name]-delays[best]>=50
    worse=before.get('worse',0)+1 if slow else 0
    return {'name':best,'worse':0} if worse>=2 else {'name':name,'worse':worse}


class ExitPlanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.access(PLANNER,os.X_OK):
            raise RuntimeError('BEZ_PLAN_BIN must identify the built real Rust bez-plan executable')

    def names(self,rounds,tiers,blocked=None,saved=None):
        """The exit after each round, one minute apart."""
        kept,names=saved or {},[]
        for index,answers in enumerate(rounds,1):
            kept=exit_plan.next_exit(PLANNER,'test',kept,answers,tiers,index*MINUTE,blocked)
            names.append(kept['name'])
        return names

    def test_the_planner_decides_as_the_gateway_did(self):
        """The one wanted difference: the winner of two rounds is the same exit."""
        dice=random.Random(20261230)
        times=[None,20,60,90,190,300,310,580,900,1900]
        for selector,tiers in render_configs.SELECTORS.items():
            exits=[name for tier in tiers for name in tier]
            kept,former=({},None)
            for step in range(1,150):
                delays={name:dice.choice(times) for name in exits}
                wanted=former_choice(former,delays,tiers)
                answers={name:(ms,None) if ms else None for name,ms in delays.items()}
                if wanted is None:
                    with self.assertRaises(exit_plan.NoHealthyExit):
                        exit_plan.next_exit(PLANNER,selector,kept,answers,tiers,step*MINUTE)
                    continue
                better=(kept.get('state') or {}).get('better')
                kept=exit_plan.next_exit(PLANNER,selector,kept,answers,tiers,step*MINUTE)
                moved_for_gain=wanted['name']!=(former or {}).get('name') and (former or {}).get('worse')
                if kept['name']!=wanted['name']:
                    self.assertTrue(moved_for_gain and better and better['target']!=wanted['name'],
                                    (selector,step,former,delays,kept))
                # Go on from the same exit and the same count of bad rounds.
                now_better=kept['state']['better']
                former={'name':kept['name'],'worse':now_better['rounds'] if now_better else 0}

    def test_claude_opens_after_a_country_was_seen_and_leaves_a_denied_one(self):
        fi,de,ru,silent=(50,'FI'),(80,'DE'),(10,'RU'),(10,None)
        rounds=[{'fi-regional':silent,'de-regional':ru},{'fi-regional':fi,'de-regional':de},
                {'fi-regional':ru,'de-regional':de},{'fi-regional':ru,'de-regional':ru}]
        self.assertEqual(self.names(rounds,GUARDED,BLOCKED,{'name':BLOCKED}),
                         [BLOCKED,'fi-regional','de-regional',BLOCKED])

    def test_an_outage_does_not_change_the_exit_of_claude(self):
        rounds=[{'fi-regional':(50,'FI')},{'fi-regional':None}]
        self.assertEqual(self.names(rounds,GUARDED,BLOCKED,{'name':BLOCKED}),['fi-regional']*2)

    def test_an_answer_outside_the_measured_exits_is_refused(self):
        asked=exit_plan.question('test',{},{'fi-regional':(50,'FI')},GUARDED,MINUTE)
        for plan in ({'family':'regional','action':'select','target':'direct','state':{}},
                     {'family':'regional','action':'restart','target':None,'state':{}},
                     {'family':'geo','action':'hold','target':None,'state':{}}):
            with self.assertRaises((ValueError,exit_plan.NoHealthyExit)):exit_plan.remembered(asked,plan)

    def test_only_a_plain_country_code_counts(self):
        self.assertEqual(policy_sync.country('fl=1\nloc=DE\nwarp=off'),'DE')
        for page in ('','loc=','loc=XYZ','xloc=DE','<html>loc=DE</html>'):
            self.assertIsNone(policy_sync.country(page))

    def test_without_the_planner_nothing_is_selected(self):
        groups={render_configs.GUARDED_SELECTOR:[BLOCKED,'fi-regional']}
        with (patch.object(policy_sync,'PLANNER','/missing/bez-plan'),patch.object(policy_sync,'saved_choice',return_value={}),
              patch.object(policy_sync,'seen_exit',return_value=(50,'FI'))):
            with self.assertRaises(OSError):policy_sync.choose_exits(groups)


if __name__=='__main__':unittest.main()
