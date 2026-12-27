import hashlib,importlib.util,io,json,os,pathlib,posixpath,stat,tarfile,tempfile,unittest
from unittest.mock import Mock,call,patch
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
    @patch("sys.stdout",new_callable=io.StringIO)
    def test_retry_only_unavailable_official_requests(self,log):
        name="adoptium-key.ts";data=b"public key fixture"
        for codes,payload,expected in (
            ([503],data,None),([503,503],data,None),
            ([503,503,503],data,j.urllib.error.HTTPError),
            ([403],data,j.urllib.error.HTTPError),
            ([503],b"x"*len(data),j.Blocked),
        ):
            with self.subTest(codes=codes,payload=payload),tempfile.TemporaryDirectory() as t,patch.object(j,"ASSETS",{name:(len(data),hashlib.sha256(data).hexdigest())}),patch.object(j.OPENER,"open") as request,patch.object(j.time,"sleep") as sleep:
                log.seek(0);log.truncate()
                failures=[j.urllib.error.HTTPError(j.KEY_URL,code,"unavailable",{},io.BytesIO()) for code in codes]
                request.side_effect=[*failures,Response(payload)]
                folder=pathlib.Path(t)
                if expected:
                    with self.assertRaises(expected):j.fetch(folder,name)
                else:
                    j.fetch(folder,name)
                    self.assertEqual((folder/name).read_bytes(),data)
                attempts=len(codes)+(expected is not j.urllib.error.HTTPError)
                self.assertEqual([c.args[0].full_url for c in request.call_args_list],[j.KEY_URL]*attempts)
                self.assertEqual(sleep.call_args_list,[call(2),call(5)][:attempts-1])
                self.assertEqual(log.getvalue().splitlines(),[f"OFFICIAL_JDK_HTTP_ERROR {name} {code} attempt {n}" for n,code in enumerate(codes,1)])
                self.assertTrue(all(e.closed for e in failures))
    def test_official_hosts_only(self):
        self.assertTrue(j.allowed(j.BASE+j.NAME));self.assertTrue(j.allowed(j.KEY_URL))
        for url in ("http://github.com/x","https://github.com.other.example/a","https://name:pass@github.com/a","https://github.com:444/a"):
            self.assertFalse(j.allowed(url))
    @unittest.skipUnless(os.name=="posix","requires actual POSIX archive modes and links")
    def test_private_archive_install_exact_modes_and_links(self):
        for bad in (None,"outside","unknown-target","bad-parent","existing","nonprivate"):
            with tempfile.TemporaryDirectory() as t:
                base=pathlib.Path(t).resolve();folder=base/"proof";folder.mkdir(mode=0o700);a=folder/"signed-synthetic.tar.gz"
                with tarfile.open(a,"w:gz") as tf:
                    for n,mode,kind,data in (("sample",0o755,"dir",None),("sample/bin",0o755,"dir",None),("sample/bin/tool",0o755,"file",b"synthetic"),("sample/read-only",0o444,"file",b"read-only"),("sample/ordinary",0o644,"file",b"ordinary"),("sample/link",0o777,"link","bin/tool")):
                        i=tarfile.TarInfo(n);i.mode=mode
                        if kind=="dir":i.type=tarfile.DIRTYPE;tf.addfile(i)
                        elif kind=="link":
                            i.type=tarfile.SYMTYPE;i.linkname="../../outside" if bad=="outside" else "missing" if bad=="unknown-target" else data;tf.addfile(i)
                        else:i.size=len(data);tf.addfile(i,io.BytesIO(data))
                    if bad=="bad-parent":
                        i=tarfile.TarInfo("sample/link/child");i.size=1;i.mode=0o644;tf.addfile(i,io.BytesIO(b"x"))
                counts={"file":3,"dir":2,"link":1}
                if bad=="existing":(folder/"installed").mkdir(mode=0o700);(folder/"installed/marker").write_bytes(b"original")
                if bad=="nonprivate":folder.chmod(0o755)
                if bad:
                    with self.assertRaises((j.Blocked,FileExistsError)):j.install_signed_tree(a,folder,root="sample",expected_counts=counts)
                    if bad=="existing":self.assertEqual((folder/"installed/marker").read_bytes(),b"original")
                    else:self.assertFalse((folder/"installed").exists())
                else:
                    old_umask=os.umask(0o077)
                    try:home=j.install_signed_tree(a,folder,root="sample",expected_counts=counts)
                    finally:os.umask(old_umask)
                    self.assertEqual(j.verify_tree(a,home,"sample"),counts)
                    self.assertEqual([stat.S_IMODE((home/n).lstat().st_mode) for n in (".","bin","bin/tool","read-only","ordinary")],[0o755,0o755,0o755,0o444,0o644])
                    self.assertEqual(os.readlink(home/"link"),"bin/tool")
                    self.assertEqual(stat.S_IMODE((folder/"installed").stat().st_mode),0o700)
                    with self.assertRaises(FileExistsError):j.install_signed_tree(a,folder,root="sample",expected_counts=counts)
                    (home/"ordinary").write_bytes(b"modified")
                    with self.assertRaises(j.Blocked):j.verify_tree(a,home,"sample")
    @unittest.skipUnless(os.name=="posix","requires real POSIX runner-owned files")
    def test_publish_only_expected_workflow_files(self):
        with tempfile.TemporaryDirectory() as t:
            base=pathlib.Path(t).resolve();home=base/"jdk";home.mkdir();env=base/"env";pa=base/"path";env.touch();pa.touch()
            with patch.dict(os.environ,{"GITHUB_ENV":str(env),"GITHUB_PATH":str(pa)}):j.publish_runner_paths(home,base)
            self.assertEqual(env.read_text(),f"JAVA_HOME={home}\nJAVA_HOME_21_X64={home}\n");self.assertEqual(pa.read_text(),f"{home/'bin'}\n")
            link=base/"link";link.symlink_to(env)
            with patch.dict(os.environ,{"GITHUB_ENV":str(link),"GITHUB_PATH":str(pa)}):
                with self.assertRaises(j.Blocked):j.publish_runner_paths(home,base)
if __name__=="__main__":unittest.main()
