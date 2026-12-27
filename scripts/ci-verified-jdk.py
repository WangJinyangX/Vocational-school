"""Install only the exact prior CI Temurin release, using its official signed archive.
No distribution fallback, credentials, dynamic latest lookup or alternate source.
"""
import hashlib
import json
import os
import pathlib
import platform
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

NAME="OpenJDK21U-jdk_x64_linux_hotspot_21.0.13.1_2.tar.gz"
VERSION="21.0.13.1"
RUNTIME="21.0.13.1+2-LTS"
ROOT="jdk-21.0.13.1+2"
BASE="https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/"
KEY_URL="https://raw.githubusercontent.com/actions/setup-java/b6effb05e454b25005698d916606bdc6ffcbf961/src/distributions/temurin/adoptium-key.ts"
ARCHIVE_SHA="bb8a93f9ae6e7a693b2b721e85dbeff26ae1a77447985a8d7afcdd9c7cf6222e"
KEY_SHA="e444aa3242cf75570d768fa7b7e360d6eb67da37ec04cca81c88a532f0055bf9"
KEY_FP="3B04D753C9050D9A5D343F39843C48A565F8F04B"
ASSETS={
    NAME:(207869899,ARCHIVE_SHA),
    NAME+".sha256.txt":(118,"88e7e7a3fc2a6bf1f51e5a83125ef6a48e547eb8a0710a28699ceda8cdf32634"),
    NAME+".json":(32266,"dc13f9d1d86ee998767cb5f803b2872c976f805c0a83acd4554302d48d3b3ec7"),
    NAME+".sig":(310,"4e4345625589bb42003d10ce96ec283e8f0c6bcb7f2f30cb8a0545c4499d61b5"),
    "adoptium-key.ts":(2032,"58ce37a58d3594d037969dbf01e30de5fb6b4f2bb65566585476076046e9dd4b"),
}
HOSTS={"github.com","release-assets.githubusercontent.com","objects.githubusercontent.com","github-releases.githubusercontent.com","raw.githubusercontent.com"}

class Blocked(RuntimeError):
    pass
def require(ok,msg):
    if not ok:
        raise Blocked(msg)
def allowed(url):
    p=urllib.parse.urlparse(url)
    return p.scheme=="https" and p.hostname in HOSTS and p.username is None and p.password is None and p.port in (None,443)
class Redirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,request,fp,code,msg,headers,newurl):
        require(allowed(newurl),"redirect outside fixed official HTTPS hosts")
        return super().redirect_request(request,fp,code,msg,headers,newurl)
OPENER=urllib.request.build_opener(Redirect())
def stream_hash(f):
    h=hashlib.sha256();n=0
    for b in iter(lambda:f.read(1024*1024),b""):
        h.update(b);n+=len(b)
    return h.hexdigest(),n
def hash_file(path):
    with path.open("rb") as f:
        return stream_hash(f)
def open_asset(url,name):
    # Retry only an unavailable response before any local file has been opened.
    for attempt in range(3):
        try:
            return OPENER.open(urllib.request.Request(url,headers={"User-Agent":"Vocational-school-pinned-CI-JDK","Accept-Encoding":"identity"}),timeout=90)
        except urllib.error.HTTPError as error:
            error.close()
            print("OFFICIAL_JDK_HTTP_ERROR",name,error.code,"attempt",attempt+1,flush=True)
            if error.code!=503 or attempt==2:
                raise
            time.sleep((2,5)[attempt])

def fetch(folder,name):
    require(name in ASSETS,"unapproved asset")
    url=KEY_URL if name=="adoptium-key.ts" else BASE+name
    require(allowed(url),"unapproved official URL")
    size,expected=ASSETS[name]
    dest=folder/name
    with open_asset(url,name) as r:
        require(r.status==200 and r.headers.get("Content-Length") in (None,str(size)),"official asset HTTP/length mismatch")
        n=0
        with dest.open("xb") as f:
            for b in iter(lambda:r.read(1024*1024),b""):
                n+=len(b);require(n<=size,"official asset exceeds size");f.write(b)
        require(n==size and hash_file(dest)==(expected,size),"official asset SHA/length mismatch")
def verify_archive(folder):
    for n,(size,sha) in ASSETS.items():
        p=folder/n
        require(p.is_file() and not p.is_symlink() and hash_file(p)==(sha,size),"fixed official material SHA/size differs")
    require((folder/(NAME+".sha256.txt")).read_text(encoding="ascii").split()==[ARCHIVE_SHA,NAME],"official checksum text differs")
    meta=json.loads((folder/(NAME+".json")).read_text(encoding="utf8"))
    require(meta.get("arch")=="x64" and meta.get("os")=="linux" and meta.get("binary_type")=="jdk" and meta.get("variant")=="temurin" and meta.get("vendor")=="Eclipse Adoptium" and meta.get("sha256")==ARCHIVE_SHA and meta["version"]["version"]==RUNTIME and meta["version"]["semver"]=="21.0.13+100000002.0.LTS","official issuance metadata differs")
    key=(folder/"adoptium-key.ts").read_bytes()
    require(hashlib.sha1(b"blob "+str(len(key)).encode()+b"\x00"+key).hexdigest()=="f7466e5e2777cb23014dc2c7af008ff310bfca1d","fixed action key Git blob differs")
    m=re.search(rb"-----BEGIN PGP PUBLIC KEY BLOCK-----[\s\S]*?-----END PGP PUBLIC KEY BLOCK-----",key)
    require(m is not None,"fixed bundled public key missing")
    public_key=m.group(0)+b"\n"
    require(hashlib.sha256(public_key).hexdigest()==KEY_SHA,"fixed public key differs")
    with tempfile.TemporaryDirectory(prefix="voc-jdk-key-",dir=folder) as t:
        cmd=["gpg","--batch","--homedir",t,"--no-auto-key-retrieve"]
        p=subprocess.run(cmd+["--import"],input=public_key,capture_output=True)
        require(p.returncode==0,"public key import failed")
        p=subprocess.run(cmd+["--status-fd","1","--verify",str(folder/(NAME+".sig")),str(folder/NAME)],capture_output=True)
        status=p.stdout.decode("utf8",errors="strict").splitlines()
        require(p.returncode==0 and any(x.startswith("[GNUPG:] VALIDSIG "+KEY_FP+" ") for x in status) and not any(any(y in x for y in ("BADSIG","ERRSIG","REVKEYSIG","EXPKEYSIG","EXPSIG")) for x in status),"official archive GPG signature invalid")
    print("OFFICIAL_SIGNED_JDK_VERIFIED",VERSION,ARCHIVE_SHA,KEY_FP,flush=True)

def verify_tree(archive,home,root=ROOT):
    expected=set();counts={"file":0,"dir":0,"link":0}
    home=home.resolve(strict=True)
    with tarfile.open(archive,"r:gz") as t:
        for member in t:
            original=pathlib.PurePosixPath(member.name)
            require(not original.is_absolute() and original.parts and original.parts[0]==root and ".." not in original.parts and "\\" not in member.name,"unexpected signed archive path")
            rel=pathlib.PurePosixPath(*original.parts[1:]).as_posix()
            require(rel not in expected,"duplicate signed archive member")
            expected.add(rel);path=home/pathlib.Path(rel)
            st=path.lstat()
            if member.isdir():
                require(stat.S_ISDIR(st.st_mode) and stat.S_IMODE(st.st_mode)==member.mode,"installed directory type/mode differs")
                counts["dir"]+=1
            elif member.issym():
                require(stat.S_ISLNK(st.st_mode) and os.readlink(path)==member.linkname and path.resolve(strict=True).is_relative_to(home),"installed link differs from signed archive")
                counts["link"]+=1
            elif member.isfile():
                require(stat.S_ISREG(st.st_mode) and st.st_size==member.size and stat.S_IMODE(st.st_mode)==member.mode,"installed file type/size/mode differs")
                with t.extractfile(member) as f:
                    require(stream_hash(f)==hash_file(path),"installed file bytes differ from signed archive")
                counts["file"]+=1
            else:
                raise Blocked("unexpected signed archive member type")
    actual={"."}
    for directory,dirs,files in os.walk(home,followlinks=False):
        for n in dirs+files:
            actual.add((pathlib.Path(directory)/n).relative_to(home).as_posix())
    require(actual==expected,"installed JDK file inventory differs from signed archive")
    return counts

def private_directory(path):
    st=path.lstat()
    require(stat.S_ISDIR(st.st_mode) and path==path.resolve(strict=True) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700,"expected private runner-owned nonlink directory")

def validate_archive_members(archive,root):
    inventory={};links={};counts={"file":0,"dir":0,"link":0}
    with tarfile.open(archive,"r:gz") as tf:
        for m in tf:
            p=pathlib.PurePosixPath(m.name)
            require(not p.is_absolute() and p.parts and p.parts[0]==root and ".." not in p.parts and "\\" not in m.name,"unexpected signed archive path")
            require(p not in inventory,"duplicate signed archive member")
            if m.isdir():kind="dir"
            elif m.isfile():kind="file"
            elif m.issym():
                kind="link";target=pathlib.PurePosixPath(m.linkname)
                require(not target.is_absolute() and "\\" not in m.linkname,"unexpected signed link")
                resolved=pathlib.PurePosixPath(posixpath.normpath(posixpath.join(str(p.parent),m.linkname)))
                require(resolved.parts and resolved.parts[0]==root,"signed link leaves archive root")
                links[p]=resolved
            else:raise Blocked("unexpected signed archive member type")
            inventory[p]=kind;counts[kind]+=1
    require(inventory.get(pathlib.PurePosixPath(root))=="dir","signed archive root must be a directory")
    for p in inventory:
        require(all(inventory.get(parent)=="dir" for parent in p.parents if parent.parts),"signed archive path has non-directory ancestor")
    require(all(target in inventory for target in links.values()),"signed link target absent")
    return counts

def install_signed_tree(archive,folder,*,root=ROOT,expected_counts=None):
    expected_counts=expected_counts or {"file":249,"dir":88,"link":205}
    private_directory(folder)
    require(archive.parent==folder and archive.is_file() and not archive.is_symlink(),"expected fixed private archive")
    counts=validate_archive_members(archive,root)
    require(counts==expected_counts,"signed archive tree count differs")
    destination=folder/"installed"
    destination.mkdir(mode=0o700)
    private_directory(destination)
    # Adoptium documents tar archive installation; preserve signed UNIX modes,
    # but use the isolated runner's ownership instead of archive UID/GID.
    subprocess.run(["tar","--extract","--gzip","--same-permissions","--no-same-owner","--file",str(archive),"--directory",str(destination)],check=True)
    home=destination/root
    require(home==home.resolve(strict=True) and home.lstat().st_uid==os.geteuid(),"installed signed root ownership/path differs")
    require(list(destination.iterdir())==[home],"unexpected installation root inventory")
    require(verify_tree(archive,home,root)==expected_counts,"installed exact official tree count differs")
    private_directory(destination)
    print("SIGNED_PRIVATE_ARCHIVE_TREE_PASS",counts,flush=True)
    return home

def publish_runner_paths(home,temp):
    require("\n" not in str(home) and "\r" not in str(home),"unexpected JDK path text")
    for variable,content in (("GITHUB_ENV",f"JAVA_HOME={home}\nJAVA_HOME_21_X64={home}\n"),("GITHUB_PATH",f"{home/'bin'}\n")):
        p=pathlib.Path(os.environ[variable]);st=p.lstat()
        require(p==p.resolve(strict=True) and p.is_relative_to(temp) and stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid(),"unexpected runner workflow command file")
        with p.open("a",encoding="utf8") as f:f.write(content)

def main(mode):
    require(os.environ.get("GITHUB_ACTIONS")=="true" and os.environ.get("RUNNER_OS")=="Linux" and os.environ.get("RUNNER_ARCH")=="X64" and platform.machine()=="x86_64","official Linux x64 runner required")
    temp=pathlib.Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    folder=temp/"vocschool-temurin-21.0.13.1+2"
    if mode=="download":
        folder.mkdir(mode=0o700)
        private_directory(folder)
        for n in (NAME+".sha256.txt",NAME+".json",NAME+".sig","adoptium-key.ts",NAME):
            fetch(folder,n)
        verify_archive(folder)
    elif mode=="install":
        private_directory(folder)
        verify_archive(folder)
        home=install_signed_tree(folder/NAME,folder)
        publish_runner_paths(home,temp)
    elif mode=="verify-installed":
        private_directory(folder)
        private_directory(folder/"installed")
        verify_archive(folder)
        home=folder/"installed"/ROOT
        require(pathlib.Path(os.environ["JAVA_HOME"])==home and pathlib.Path(os.environ["JAVA_HOME_21_X64"])==home and home==home.resolve(strict=True) and home.lstat().st_uid==os.geteuid(),"unexpected private installed JDK identity")
        counts=verify_tree(folder/NAME,home)
        require(counts=={"file":249,"dir":88,"link":205},"installed exact official tree count differs")
        fields={line.split("=",1)[0]:line.split("=",1)[1].strip().strip('"') for line in (home/"release").read_text(encoding="utf8").splitlines() if "=" in line}
        require(fields.get("JAVA_VERSION")==VERSION and fields.get("JAVA_RUNTIME_VERSION")==RUNTIME and fields.get("IMPLEMENTOR")=="Eclipse Adoptium" and fields.get("OS_ARCH")=="x86_64","installed release metadata differs")
        for command in ("java","javac"):
            require(pathlib.Path(shutil.which(command) or "").resolve(strict=True)==(home/"bin"/command).resolve(strict=True),"PATH tool differs from verified JAVA_HOME")
        java=subprocess.run([str(home/"bin/java"),"-version"],capture_output=True)
        javac=subprocess.run([str(home/"bin/javac"),"-version"],capture_output=True)
        require(java.returncode==javac.returncode==0 and ('openjdk version "'+VERSION+'"').encode() in java.stderr and ("Temurin-"+VERSION+"+2").encode() in java.stderr and javac.stdout.decode().strip()=="javac "+VERSION,"actual verified JDK execution reports wrong version")
        print("INSTALLED_SIGNED_TREE_AND_JAVA_PASS",VERSION,counts,flush=True)
    else:
        raise Blocked("unknown fixed operation")
if __name__=="__main__":
    try:
        require(len(sys.argv)==2,"one fixed operation required")
        main(sys.argv[1])
    except urllib.error.HTTPError as e:
        print("OFFICIAL_JDK_HTTP_BLOCKED",e.code)
        sys.exit(1)
    except Exception as e:
        print("VERIFIED_JDK_BLOCKED",str(e) if isinstance(e,Blocked) else type(e).__name__)
        sys.exit(1)
