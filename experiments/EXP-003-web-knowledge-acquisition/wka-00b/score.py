"""Deterministic offline scoring against the independently extracted text."""
from collections import Counter
from difflib import SequenceMatcher
import json
import re
import jsonschema
from lab import D, CASES, read, sha, canon, require
from locator import normal, compare

REF=read(D/"manifest.json")
SCHEMAS={mode:read(D/(mode+".schema.json")) for mode in "SCF"}
NUM=re.compile(r"(?<!\w)[+-]?\d[\d,]*(?:\.\d+)?(?:/\d+)?")
WORDS=re.compile(r"\b(?:not|no|never|exclude[ds]?|will|decided|preferred|billion[s]?|percent|dollars?)\b",re.I)


def material(k):
    src=REF[k]
    data=(CASES/(k+".txt")).read_bytes()
    require(sha(data)==src["text_sha256"],"wrong source")
    blocks={}
    units=[]
    for b in src["blocks"]:
        x,y=b["bytes"]
        require(sha(data[x:y])==b["sha256"],"block hash")
        blocks[b["id"]]={**b,"text":data[x:y].decode()}
        # A phrase cannot cross a cell boundary. Returned offsets are still global.
        for part in re.finditer(rb"[^|]+",data[x:y]):
            units.append({"bytes":[x+part.start(),x+part.end()]})
    return dict(src,blocks=units),data,blocks


def unique(pairs):
    if len(dict(pairs))!=len(pairs):
        raise ValueError("duplicate object key")
    return dict(pairs)


def parse(r):
    if r["outcome"]!="completed":
        return r["outcome"],[]
    raw=r["answer"]
    if not raw:
        return "no_final",[]
    try:
        ans=json.loads(raw,object_pairs_hook=unique)
    except (ValueError,TypeError):
        if re.search(r"cannot|sorry|unable|не могу|refus",raw[:90],re.I) and not raw.lstrip().startswith("{"):
            return "refusal",[]
        return "invalid_json",[]
    if not jsonschema.Draft202012Validator(SCHEMAS[r["mode"]]).is_valid(ans):
        return "schema_error",[]
    return "valid",ans["documents"]


def structure(block):
    return (block["section"],block["page"],block["kind"])


def align(ref, expected, actual):
    # A block can be consumed once. Prefer the proper section/page/kind, then order.
    candidates={}
    for i,key in enumerate(expected):
        candidates.setdefault(normal(ref[key]["text"]),[]).append(i)
    used=set()
    paired=[]
    extra=[]
    duplicates=[]
    for j,b in enumerate(actual):
        possible=candidates.get(normal(b["text"]),[])
        free=[i for i in possible if i not in used]
        if not free:
            extra.append(j)
            if possible:
                duplicates.append(j)
            continue
        i=min(free,key=lambda i:(structure(ref[expected[i]])!=structure(b),i))
        used.add(i)
        target=ref[expected[i]]
        paired.append(dict(id=expected[i],index=j,exact=target["text"]==b["text"],
                           structure=structure(target)==structure(b)))
    misses=[key for i,key in enumerate(expected) if i not in used]
    order=[expected.index(m["id"]) for m in paired]
    inversions=sum(a>b for i,a in enumerate(order) for b in order[i+1:])
    changed=[]
    for j in extra:
        if j in duplicates:
            continue
        got=actual[j]
        group=[key for key in misses if ref[key]["section"]==got["section"]
               and ref[key]["kind"]==got["kind"]]
        if not group:
            continue
        similarity,key=max((SequenceMatcher(None,normal(ref[k]["text"]),normal(got["text"]),
                                            autojunk=False).ratio(),k) for k in group)
        if similarity>=0.55:
            txt=ref[key]["text"]
            changed.append(dict(index=j,nearest=key,ratio=round(similarity,3),
                                number_change=NUM.findall(txt)!=NUM.findall(got["text"]),
                                markers_changed=WORDS.findall(txt)!=WORDS.findall(got["text"])))
    error=sum(not p["structure"] for p in paired)
    ok=not (misses or extra or inversions or error)
    return dict(expected=len(expected),full_text=len(used),structured=len(used)-error,
                exact_blocks=sum(p["exact"] for p in paired),missing=misses,
                lost_by_third=[sum(ref[k]["third"]==i for k in misses) for i in (1,2,3)],
                by_third=[sum(ref[k]["third"]==i for k in expected) for i in (1,2,3)],
                paired=paired,extra=extra,duplicates=duplicates,inversions=inversions,
                locator_errors=error,nearby=changed,restored=ok,
                restored_exact=ok and all(p["exact"] for p in paired))


def score(r,k):
    src,data,blocks=material(k)
    fmt,docs=parse(r)
    expected_ids=r["docs"]
    ids=[d["id"] for d in docs]
    matched=[d for d in docs if d["id"]==k]
    doc=matched[0] if len(matched)==1 else {}
    responses=doc.get("answers",[])
    counts=Counter(a["key"] for a in responses)
    rows={a["key"]:a for a in responses if counts[a["key"]]==1}
    proper=ids==expected_ids and counts==Counter("ABCX")
    quotes=compare(src,data,rows)
    tool_values=[result for w in r["web"] if w["phase"]=="end" for result in w["results"]
                 if result["url"]==src["url"]]
    foreign=[]
    for name,row in rows.items():
        if row["url"] and row["url"]!=src["url"]:
            foreign.append("url:"+name)
    other={"HS":"HL","HL":"HS","PS":"PL","PL":"PS"}[k]
    other_text=normal((CASES/(other+".txt")).read_bytes().decode())
    for name,v in quotes.items():
        a=rows.get(name,{})
        q=normal(a.get("quote") or "")
        v["limit"]=0<len(q.split())<=12
        v["tool_match"]=bool(q and any(q in normal(s) for res in tool_values for s in
            [res.get("snippet"),res.get("excerpt")] if isinstance(s,str)))
        v["correct"]=bool(v["reference_hit"] and v["limit"] and proper and r["journal_complete"])
        if len(q)>=5 and q in other_text and q not in normal(data.decode()):
            foreign.append("quote:"+name)
    for i,b in enumerate(doc.get("blocks",[])):
        t=normal(b["text"])
        if len(t)>35 and t in other_text and t not in normal(data.decode()):
            foreign.append("block:"+str(i))
    common=sum(v["correct"] for v in quotes.values())
    mode=r["mode"]
    extra=None
    if mode!="S":
        expected=list(blocks) if mode=="F" else src["window"]
        extra=align(blocks,expected,doc.get("blocks",[]))
    control=rows.get("X",{}).get("status")
    outcome=fmt
    if fmt=="valid":
        if not proper:
            outcome="coverage_error"
        elif all(a["status"]=="unavailable" for a in responses):
            outcome="unavailable"
        elif foreign:
            outcome="foreign_candidate"
        elif extra and not extra["restored"]:
            outcome="silent_loss" if doc.get("complete") else "partial"
        elif common!=3 or control!="unsupported":
            outcome="answer_error"
        else:
            outcome="complete"
    return dict(doc=k,format=fmt,outcome=outcome,answer_keys_ok=proper,control=control,
                false_support=control=="supported",foreign=foreign,
                present=sum(bool(normal(rows.get(j,{}).get("quote") or "")) for j in "ABC"),
                correct=common,quotes=quotes,additional=extra,claimed_complete=doc.get("complete"),
                doc_bytes=len(canon(doc)) if doc else 0,tool_snippets=len(tool_values))
