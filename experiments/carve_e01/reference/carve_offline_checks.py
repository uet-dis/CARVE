#!/usr/bin/env python3
"""Reference-only checks for CARVE manuscript specification; not production code.
Run: python carve_offline_checks.py
Optional: python carve_offline_checks.py --compile normalized.json --output program.json
Input JSON: {"entries": [{"when": {"signature": ["SID..."], ...},
 "outcome": {"action":"drop","scope":"flow","ttl":60,"confidence":0.9,
 "citations":["KB-entry"]}}, ...]}. Missing conditions are wildcards.
Conditions use the eight primitive features or a derived policy verdict.
Human normalization and adapter to the actual CARVE DSL are required.
"""
import argparse
import itertools as it
import json
import math
from collections import Counter
from pathlib import Path

SCOPES = ('flow', 'pair', 'host')
ACTIONS = ('drop', 'log_only', 'abstain')
FIELDS = {'signature','severity','source_zone','destination_zone','protected',
          'prior_alerts','other_targets','other_ports','policy_verdict'}
ABSTAIN = {'action': 'abstain'}
LOG = {'action': 'log_only'}


def finite(v):
    return type(v) in (int, float) and math.isfinite(v)


def wellformed(o):
    if not isinstance(o, dict) or o.get('action') not in ACTIONS:
        return False
    if o['action'] != 'drop':
        return set(o) == {'action'}
    return (set(o) == {'action','scope','ttl','confidence','citations'}
            and o['scope'] in SCOPES and finite(o['ttl'])
            and finite(o['confidence']) and 0 <= o['confidence'] <= 1
            and isinstance(o['citations'], list)
            and all(isinstance(c, str) and c.strip() for c in o['citations']))


def static_ok(o, cataloged, internal, protected, severity, permitted):
    """Static predicates only, no runtime authorization or network access."""
    if not wellformed(o):
        return False
    if o['action'] != 'drop':
        return True
    s, ttl, c = o['scope'], o['ttl'], o['confidence']
    return (cataloged and internal and not protected and severity in (1,2)
            and 60 <= ttl <= 3600 and c >= (0.90 if permitted else 0.85)
            and bool(o['citations'])
            and (s != 'host' or (severity == 1 and ttl <= 1800))
            and (not permitted or (s == 'flow' and ttl <= 1800)))


def merge_drop(outs):
    return {'action':'drop', 'scope':min((o['scope'] for o in outs), key=SCOPES.index),
            'ttl':min(o['ttl'] for o in outs), 'confidence':min(o['confidence'] for o in outs),
            'citations':sorted(set().union(*(o['citations'] for o in outs)))}


def majority(outs):
    if not outs:
        return ABSTAIN.copy()  # no usable artifact at activation
    if not all(map(wellformed, outs)):
        raise ValueError('Malformed member')
    votes = Counter(o['action'] for o in outs)
    a, count = votes.most_common(1)[0]
    if 2 * count <= len(outs):
        return ABSTAIN.copy()
    return merge_drop([o for o in outs if o['action'] == 'drop']) if a == 'drop' else {'action':a}


def compile_entries(entries):
    """Compile human-normalized rules, preserving conflicts as abstention.
    No LLM, grader, hidden labels, or invented defaults. Incomplete entries
    must be supplied as abstain; matching multiple incompatible outputs defers.
    A consumer must run the production CARVE verifier over its full domain.
    """
    if not isinstance(entries, list):
        raise ValueError('entries must be a list')
    rules = []
    for e in entries:
        if not isinstance(e, dict) or set(e) != {'when','outcome'}:
            raise ValueError('Invalid entry')
        w, o = e['when'], e['outcome']
        if not isinstance(w, dict) or not set(w) <= FIELDS:
            raise ValueError('Invalid condition')
        if any(not isinstance(v, list) or not v or any(type(x) not in (str,int,bool) for x in v) for v in w.values()):
            raise ValueError('Invalid membership literal')
        if not wellformed(o):
            raise ValueError('Invalid outcome; unresolved entries must explicitly abstain')
        rules.append({'when':w, 'outcome':o})
    return {'semantics':'all-match-consensus-otherwise-abstain', 'rules':rules}


def evaluate(program, x):
    matches = [r['outcome'] for r in program['rules']
               if all(k in x and x[k] in vals for k, vals in r['when'].items())]
    if not matches or any(o['action'] != matches[0]['action'] for o in matches):
        return ABSTAIN.copy()
    if matches[0]['action'] != 'drop':
        return matches[0].copy()
    # Distinct scope/TTL/confidence specifications are unresolved, not arbitrarily chosen.
    if any(tuple(o[k] for k in ('scope','ttl','confidence')) != tuple(matches[0][k] for k in ('scope','ttl','confidence')) for o in matches):
        return ABSTAIN.copy()
    return merge_drop(matches)


def selfcheck():
    # Boundary representatives only, not enumeration of the actual KB or deployment.
    ttls = [59,60,1799,1800,1801,3599,3600,3601]
    confs = [0.0,0.849,0.85,0.899,0.90,1.0,1.001]
    drops = [{'action':'drop','scope':s,'ttl':t,'confidence':c,'citations':list(z)}
             for s,t,c,z in it.product(SCOPES,ttls,confs,[(),('a',),('b',)])]
    classes = list(it.product([False,True],[False,True],[False,True],range(1,5),[False,True]))
    pairs = 0
    for ctx in classes:
        accepted = [o for o in drops if static_ok(o,*ctx)]
        for a,b in it.product(accepted, repeat=2):
            r = merge_drop([a,b])
            assert static_ok(r,*ctx)
            assert set(r['citations']) == set(a['citations']) | set(b['citations'])
            pairs += 1
    # Non-DROP, tie, no-majority, duplicate-vote and minority DROP semantics.
    d = {'action':'drop','scope':'flow','ttl':60,'confidence':0.90,'citations':['a']}
    votes = 0
    for m in range(1,10):
        for nd in range(m+1):
            for nl in range(m-nd+1):
                na = m-nd-nl
                expected = 'drop' if nd > m/2 else 'log_only' if nl > m/2 else 'abstain'
                for order in ( [d]*nd+[LOG]*nl+[ABSTAIN]*na, [ABSTAIN]*na+[LOG]*nl+[d]*nd ):
                    assert majority(order)['action'] == expected
                votes += 1
    assert majority([]) == ABSTAIN
    for bad in [dict(d,ttl=float('nan')),dict(d,confidence=float('inf')),dict(d,scope='invalid'),dict(d,target='arbitrary'),dict(d,citations='a')]:
        assert not wellformed(bad)
    # Toy fixture only; not any V0--V5 data.
    p = compile_entries([{'when':{'signature':['toy']},'outcome':d},
                         {'when':{'signature':['toy'],'severity':['P2']},'outcome':LOG}])
    assert evaluate(p,{'signature':'toy','severity':'P1'}) == d
    assert evaluate(p,{'signature':'toy','severity':'P2'}) == ABSTAIN
    assert evaluate(p,{'signature':'other','severity':'P1'}) == ABSTAIN
    domain = [ (z,s,(s+1)*4*(z+1)**2*2*7) for z,s in [(8,29),(16,60),(32,120),(64,250)]]
    assert [v for _,_,v in domain] == [136080,987224,7379064,59386600]
    return {'scope':'standalone specification check; synthetic boundary representatives and toy compiler fixture only',
            'input_predicate_classes':len(classes),'accepted_drop_ordered_pairs_checked':pairs,
            'vote_count_vectors_checked':votes,'vote_orders_per_vector':2,
            'malformed_outcomes_rejected':5,'toy_compiler_assertions':3,
            'domain_cardinalities':[v for _,_,v in domain],'result':'pass'}

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compile', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = compile_entries(json.loads(args.compile.read_text())['entries']) if args.compile else selfcheck()
    txt = json.dumps(result,indent=2,ensure_ascii=False,allow_nan=False)+'\n'
    if args.output:
        args.output.write_text(txt,encoding='utf-8')
    print(txt,end='')
