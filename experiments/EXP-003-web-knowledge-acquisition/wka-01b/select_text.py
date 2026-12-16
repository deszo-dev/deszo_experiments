"""Frozen selector. Inputs are the public projection and visible requirements only."""
import re


def terms(text):
    return {s[:5] for s in re.findall(r"\w+", text.casefold().replace("ё","е"))
            if len(s)>=4 or s.isdigit()}


def select(blocks, questions):
    if any(b["kind"]=="cell" for b in blocks):
        return list(range(len(blocks)))
    n=len(blocks)
    budget=max(2,(n+1)//2)
    choices={0}
    headings={}
    last=0
    features={}
    for i,b in enumerate(blocks):
        if b["kind"]=="heading":
            last=i
        else:
            features[i]=terms(b["text"])
            headings[i]=last
    ranked=[]
    for q in questions:
        tokens=terms(q["requirement"])
        ranked.append(sorted(features,key=lambda i:(-len(tokens&features[i]),i)))
    for layer in zip(*ranked):
        for i in layer:
            if len(choices)<budget:
                choices.update((headings[i],i))
        if len(choices)>=budget:
            break
        for i in layer:
            for near in (i-1,i+1):
                if len(choices)<budget and near in features:
                    choices.update((headings[near],near))
        if len(choices)>=budget:
            break
    return sorted(choices)
