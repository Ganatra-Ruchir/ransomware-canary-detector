import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

spec=importlib.util.spec_from_file_location("adapter",Path(__file__).with_name("ember_to_sentinel.py"))
adapter=importlib.util.module_from_spec(spec)
spec.loader.exec_module(adapter)

def fixture(h, label=1):
    counts=[0]*256
    counts[0]=2
    counts[65]=2
    return {"sha256":h*64,"label":label,"general":{"size":4},"histogram":counts}

class Tests(unittest.TestCase):
    def test_features(self):
        self.assertEqual(adapter.row(fixture("a"))[2:5],(0.125,0.5,0.5))
        self.assertIsNone(adapter.row(fixture("a",-1)))
        obj=fixture("a")
        obj["general"]["size"]=5
        self.assertIsNone(adapter.row(obj))
    def test_disjoint_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            a=root/"train.jsonl";b=root/"test.jsonl"
            a.write_text("\n".join(map(json.dumps,[fixture("a"),fixture("a"),fixture("b",0)])))
            b.write_text("\n".join(map(json.dumps,[fixture("a"),fixture("c",0)])))
            train,skipped=adapter.convert([a],root/"train.csv",40,set())
            test,_=adapter.convert([b],root/"test.csv",40,train)
            self.assertEqual(len(train),2)
            self.assertEqual(skipped,1)
            self.assertEqual(test,{"c"*64})
            with self.assertRaises(FileExistsError):
                adapter.convert([a],root/"train.csv",40,set())
if __name__=="__main__":
    unittest.main()
