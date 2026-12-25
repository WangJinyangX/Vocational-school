import hashlib,importlib.util,io,json,os,pathlib,posixpath,stat,tarfile,tempfile,unittest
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
    @unittest.skipUnless(os.name=="posix","requires actual POSIX filesystem modes")
    def test_only_signed_cache_root_mode_is_restored(self):
        with tempfile.TemporaryDirectory() as t:
            base=pathlib.Path(t).resolve();cache=base/"cache";cache.mkdir()
            home=cache/"Java_jdkfile_jdk"/"21.0.13-100000002.0.LTS"/"x64";home.mkdir(parents=True);(home/"bin").mkdir();(home/"bin/tool").write_bytes(b"synthetic")
            archive=base/"signed-structure.tar.gz"
            with tarfile.open(archive,"w:gz") as tf:
                for rel,mode in ((".",0o755),("bin",0o755),("bin/tool",0o644)):
                    p=home/rel;p.chmod(mode);i=tarfile.TarInfo("sample" if rel=="." else "sample/"+rel);i.mode=mode
                    if p.is_dir():i.type=tarfile.DIRTYPE;tf.addfile(i)
                    else:i.size=p.stat().st_size;tf.addfile(i,io.BytesIO(p.read_bytes()))
            counts={"file":1,"dir":2,"link":0}
            for mode in (0o755,0o775,0o2755,0o2775):
                home.chmod(mode)
                if mode!=0o755:
                    with self.assertRaises(j.Blocked):j.verify_tree(archive,home,"sample")
                self.assertEqual(j.normalize_toolcache_root(archive,home,cache,root="sample",expected_counts=counts),counts)
                self.assertEqual(stat.S_IMODE(home.stat().st_mode),0o755)
                self.assertEqual(stat.S_IMODE((home/"bin").stat().st_mode),0o755)
                self.assertEqual(stat.S_IMODE((home/"bin/tool").stat().st_mode),0o644)
            for condition in ("unsafe-root","child-mode","content","wrong-home","symlink-home","wrong-owner"):
                home.chmod(0o777 if condition=="unsafe-root" else 0o775)
                if condition=="child-mode":(home/"bin").chmod(0o777)
                if condition=="content":(home/"bin/tool").write_bytes(b"modified!")
                try:
                    selected=home
                    if condition=="wrong-home":selected=home/"bin"
                    if condition=="symlink-home":
                        moved=home.with_name("moved");home.rename(moved);home.symlink_to(moved,target_is_directory=True)
                    with patch.object(j.os,"geteuid",return_value=(home.stat().st_uid+1 if condition=="wrong-owner" else os.geteuid())):
                        with self.assertRaises(j.Blocked):j.normalize_toolcache_root(archive,selected,cache,root="sample",expected_counts=counts)
                    self.assertEqual(stat.S_IMODE(home.stat().st_mode),0o777 if condition=="unsafe-root" else 0o775)
                finally:
                    if condition=="symlink-home":home.unlink();moved.rename(home)
                    (home/"bin").chmod(0o755);(home/"bin/tool").write_bytes(b"synthetic");(home/"bin/tool").chmod(0o644)
if __name__=="__main__":unittest.main()
