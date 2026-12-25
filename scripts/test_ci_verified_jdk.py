import hashlib,importlib.util,io,json,pathlib,posixpath,stat,tarfile,tempfile,unittest
from unittest.mock import Mock,patch
P=pathlib.Path(__file__).parent
spec=importlib.util.spec_from_file_location("verified_jdk",P/"ci-verified-jdk.py")
j=importlib.util.module_from_spec(spec);spec.loader.exec_module(j)

class Response(io.BytesIO):
    def __init__(self,data,status=200,length=None):
        super().__init__(data);self.status=status;self.headers={"Content-Length":str(len(data) if length is None else length)}
class Contract(unittest.TestCase):
    def synthetic(self,base,wrong_mode=False,wrong_root=False):
        home=base/"home";home.mkdir();(home/"bin").mkdir();(home/"bin/tool").write_bytes(b"synthetic")
        archive=base/"archive.tar.gz";root="synthetic"
        with tarfile.open(archive,"w:gz") as t:
            for rel in (".","bin","bin/tool"):
                p=home/rel;i=tarfile.TarInfo(root if rel=="." else root+"/"+rel)
                i.mode=stat.S_IMODE(p.stat().st_mode)+(1 if wrong_mode and rel=="bin/tool" else 0)
                if p.is_dir():i.type=tarfile.DIRTYPE;t.addfile(i)
                else:i.size=p.stat().st_size;t.addfile(i,io.BytesIO(p.read_bytes()))
            if wrong_root:
                i=tarfile.TarInfo("../other");i.size=1;t.addfile(i,io.BytesIO(b"x"))
        return home,archive
    def test_signed_tree_exact(self):
        with tempfile.TemporaryDirectory() as t:
            home,a=self.synthetic(pathlib.Path(t));self.assertEqual(j.verify_tree(a,home,"synthetic"),{"file":1,"dir":2,"link":0})
    def test_signed_tree_modified_or_extra_or_missing(self):
        for condition in ("bytes","extra","missing"):
            with tempfile.TemporaryDirectory() as t:
                h,a=self.synthetic(pathlib.Path(t))
                if condition=="bytes":(h/"bin/tool").write_bytes(b"changed!!")
                elif condition=="extra":(h/"unknown").write_bytes(b"x")
                else:(h/"bin/tool").unlink()
                with self.assertRaises((j.Blocked,FileNotFoundError)):j.verify_tree(a,h,"synthetic")
    def test_signed_tree_path_or_mode_mismatch(self):
        for kwargs in ({"wrong_mode":True},{"wrong_root":True}):
            with tempfile.TemporaryDirectory() as t:
                h,a=self.synthetic(pathlib.Path(t),**kwargs)
                with self.assertRaises(j.Blocked):j.verify_tree(a,h,"synthetic")
    def test_fixed_download_identity(self):
        n=j.NAME+".sig";b=b"synthetic"
        for payload,status,length,expected in ((b,200,len(b),True),(b,403,len(b),False),(b,200,len(b)+1,False),(b"wrong!!!!",200,len(b),False)):
            with tempfile.TemporaryDirectory() as t,patch.object(j,"ASSETS",{n:(len(b),hashlib.sha256(b).hexdigest())}),patch.object(j,"OPENER",Mock()) as o:
                o.open.return_value=Response(payload,status,length)
                if expected:j.fetch(pathlib.Path(t),n)
                else:
                    with self.assertRaises(j.Blocked):j.fetch(pathlib.Path(t),n)
                self.assertEqual(o.open.call_count,1)
    def test_official_hosts_only(self):
        self.assertTrue(j.allowed(j.BASE+j.NAME));self.assertTrue(j.allowed(j.KEY_URL))
        for url in ("http://github.com/x","https://github.com.other.example/a","https://name:pass@github.com/a","https://github.com:444/a"):
            self.assertFalse(j.allowed(url))
if __name__=="__main__":unittest.main()
