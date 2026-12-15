from unittest import TestCase
import json
from lab import *
from locator import compare, normal
from score import material, align, score, REF
from run import JOBS, task, delta


class Study(TestCase):
    def test_corpus(self):
        for k in REF:
            src,data,blocks=material(k)
            for i,(qid,a) in enumerate(src["anchors"].items()):
                x,y=a["bytes"]
                self.assertEqual(sha(data[x:y]),a["sha256"])
                self.assertEqual(3*x//len(data),i)
                r={key:a[key] for key in ("section","point","row","column","unit","page") if key in a}
                r.update(status="supported",url=src["url"],quote=normal(data[x:y].decode()))
                self.assertTrue(compare(src,data,{qid:r})[qid]["reference_hit"])
            self.assertTrue(align(blocks,list(blocks),list(blocks.values()))["restored_exact"])

    def test_same_table(self):
        def numbers(k):
            return [b["text"].split(" | ")[1:] for b in material(k)[2].values() if b["kind"]=="row"]
        self.assertEqual(numbers("HL"),numbers("PL"))
        self.assertEqual(set(map(len,numbers("HL"))),{13})
        self.assertEqual(len(numbers("HL")),63)

    def test_local_history(self):
        first,second=read(CASES/"controls.json")
        self.assertIn(first["planned"],normal(first["text"]))
        self.assertIn(first["actual"],normal(first["text"]))
        self.assertNotIn(first["negative"],normal(first["text"]))
        self.assertIn(second["risk"],normal(second["text"]))

    def test_one_to_one(self):
        b=dict(section="x",page=1,kind="heading",text="title",third=1)
        c=dict(b,page=2)
        ref={"a":b,"b":c}
        self.assertTrue(align(ref,list(ref),[b,c])["restored"])
        v=align(ref,list(ref),[c,b,b])
        self.assertEqual(v["inversions"],1)
        self.assertEqual(v["duplicates"],[2])
        self.assertFalse(v["restored"])

    def test_wrong_cell(self):
        src,data,blocks=material("HL")
        a=src["anchors"]["B"]
        row=dict(section="levels",point=None,page=None,row=a["row"],unit=a["unit"],
                 column="Oct 2024",status="supported",url=src["url"],quote="567.0")
        self.assertFalse(compare(src,data,{"B":row})["B"]["reference_hit"])
        row.update(column=a["column"],quote="568.5 | 567.0")
        self.assertFalse(compare(src,data,{"B":row})["B"]["reference_hit"])

    def test_document_substitution(self):
        r=dict(mode="C",web=[],outcome="completed",docs=["HS","HL"],journal_complete=True,
               answer=json.dumps({"documents":[dict(id="HS",answers=[],blocks=[])]}))
        self.assertEqual(score(r,"HL")["correct"],0)
        self.assertEqual(score(r,"HS")["outcome"],"coverage_error")

    def test_timing(self):
        self.assertEqual(delta(dict(a=14,b=0),dict(a=11,b=2)),dict(a=3,b=None))
        self.assertIsNone(delta(dict(a=10),None))

    def test_repeats(self):
        self.assertEqual(len(JOBS),21)
        for repeat in [j for j in JOBS if j["stage"] in ("B3","I","T")]:
            base=next(j for j in JOBS if j["stage"]=="B1" and j["mode"]==repeat["mode"]
                      and j["docs"]==repeat["docs"])
            self.assertEqual(task(base),task(repeat))
