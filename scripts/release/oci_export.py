"""Bind a Buildx output whose Docker engine exposes an OCI manifest/index rather than config ID."""
import gzip
import hashlib
import io
import json
import re
import tarfile
import subprocess

DIGEST=re.compile(r'sha256:[0-9a-f]{64}')
BLOB=re.compile(r'blobs/sha256/([0-9a-f]{64})')


def need(ok, reason):
    if not ok: raise ValueError(reason)


def sha(raw):return 'sha256:'+hashlib.sha256(raw).hexdigest()


def digest_stream(stream):
    h=hashlib.sha256();size=0
    for block in iter(lambda:stream.read(1024*1024),b''):
        size+=len(block);h.update(block)
    return 'sha256:'+h.hexdigest(),size


def bind_archive(stream,metadata,actual,layers):
    root=metadata.get('containerimage.digest'); config=metadata.get('containerimage.config.digest');declared=metadata.get('containerimage.descriptor',{})
    need(isinstance(root,str) and DIGEST.fullmatch(root) and (config is None or DIGEST.fullmatch(config)) and (not declared or declared.get('digest')==root),'invalid Buildx OCI root')
    blobs={}; seen=set(); archive_index=None
    with tarfile.open(fileobj=stream,mode='r|*') as tf:
        for member in tf:
            name=member.name.removeprefix('./');need(name not in seen,'duplicate image archive member');seen.add(name)
            path=BLOB.fullmatch(name)
            if name!='index.json' and not path:continue
            need(member.isfile(),'OCI metadata/blob not regular')
            with tf.extractfile(member) as source:
                if member.size<=16*1024*1024:
                    raw=source.read();need(len(raw)==member.size,'short archive blob')
                    hashed=sha(raw);diff=hashed;obj=None
                    if path:need(hashed=="sha256:"+path[1],"OCI blob digest differs before decompression")
                    if raw.startswith(b'\x1f\x8b'):
                        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as expanded:diff,_=digest_stream(expanded)
                    elif raw.lstrip().startswith(b'{'):
                        try:obj=json.loads(raw)
                        except (ValueError,UnicodeError):pass
                else:
                    buffered=io.BufferedReader(source);magic=buffered.peek(2)[:2];obj=None
                    if magic==b'\x1f\x8b':
                        class HashReader:
                            def __init__(self,f):self.f=f;self.hash=hashlib.sha256();self.count=0
                            def read(self,n=-1):
                                b=self.f.read(n);self.hash.update(b);self.count+=len(b);return b
                        reader=HashReader(buffered)
                        with gzip.GzipFile(fileobj=reader) as expanded:diff,_=digest_stream(expanded)
                        need(not reader.read(1) and reader.count==member.size,'short compressed archive blob');hashed='sha256:'+reader.hash.hexdigest()
                    else:hashed,count=digest_stream(buffered);need(count==member.size,'short archive blob');diff=hashed
                if path:
                    need(hashed=='sha256:'+path[1] and hashed not in blobs,'OCI blob digest mismatch');blobs[hashed]=(member.size,diff,obj)
                else:
                    need(isinstance(obj,dict) and obj.get('schemaVersion')==2,'invalid archive index');archive_index=obj
    need(archive_index is not None,'OCI archive index missing')
    def item(descriptor):
        d=descriptor.get('digest');size=descriptor.get('size')
        need(isinstance(d,str) and DIGEST.fullmatch(d) and type(size) is int and d in blobs and blobs[d][0]==size,'OCI descriptor identity differs')
        return d,blobs[d]
    matches=[]
    def walk(doc,chain):
        if 'manifests' in doc:
            for desc in doc['manifests']:
                platform=desc.get('platform',{});annotation=desc.get('annotations',{})
                if annotation.get('vnd.docker.reference.type')=='attestation-manifest' or (platform.get('os') and platform.get('architecture') and (platform['os'],platform['architecture'])!=('linux','amd64')):continue
                h,row=item(desc);need(h not in chain and len(chain)<16 and isinstance(row[2],dict),'invalid OCI ancestry')
                walk(row[2],chain+[h])
        elif 'config' in doc and root in chain:
            ch,c=item(doc['config']);cfg=c[2]
            need(isinstance(cfg,dict),'missing exact OCI config')
            if (cfg.get('os'),cfg.get('architecture'))!=('linux','amd64'):return
            descriptors=[item(d) for d in doc.get('layers',[])]
            diffIDs=cfg.get('rootfs',{}).get('diff_ids')
            need(bool(descriptors) and diffIDs==layers and [row[1] for _,row in descriptors]==layers and (config is None or ch==config),'actual OCI config or uncompressed layers differ')
            matches.append({'kind':'oci-manifest','root':root,'config':ch,'manifest':chain[-1],'ancestry':chain,'orderedDiffIDs':layers,'storedLayerDigests':[h for h,_ in descriptors],'engineID':actual})
    walk(archive_index,[])
    need(len(matches)==1 and actual in {root,matches[0]['config'],matches[0]['manifest']},'Buildx root does not bind exactly one loaded Linux/amd64 image')
    if declared and 'size' in declared:need(declared['size']==blobs[root][0],'Buildx root descriptor size differs')
    return matches[0]


def validate_export(metadata,proof,actual):
    need(isinstance(actual,str) and DIGEST.fullmatch(actual) and proof.get('engineID')==actual,'exported image ID differs')
    cfg=metadata.get('containerimage.config.digest');root=metadata.get('containerimage.digest')
    if proof.get('kind')=='direct-config':
        need(set(proof)=={'kind','config','engineID'} and cfg==actual==proof['config'],'direct exported config differs');return
    need(set(proof)=={'kind','root','config','manifest','ancestry','orderedDiffIDs','storedLayerDigests','engineID'} and proof['kind']=='oci-manifest' and root==proof['root'] and (cfg is None or cfg==proof['config']) and actual in {root,proof['manifest'],proof['config']},'exported OCI identity differs')
    need(all(isinstance(x,list) and len(x)>0 and all(isinstance(d,str) and DIGEST.fullmatch(d) for d in x) for x in (proof['ancestry'],proof['orderedDiffIDs'],proof['storedLayerDigests'])) and root in proof['ancestry'] and proof['manifest']==proof['ancestry'][-1] and DIGEST.fullmatch(proof['config']) and len(proof['orderedDiffIDs'])==len(proof['storedLayerDigests']),'exported OCI ancestry/layers missing')


def bind_export(tag,metadata,inspect):
    actual=inspect['Id'];need((inspect['Os'],inspect['Architecture'])==('linux','amd64'),'unexpected exported image platform');layers=inspect['RootFS']['Layers']
    need(bool(layers) and all(DIGEST.fullmatch(d) for d in layers),'no actual image layers')
    cfg=metadata.get('containerimage.config.digest')
    if cfg==actual:
        proof={'kind':'direct-config','config':cfg,'engineID':actual}
    else:
        with subprocess.Popen(['docker','image','save',tag],stdout=subprocess.PIPE) as proc:
            try:
                proof=bind_archive(proc.stdout,metadata,actual,layers)
                while proc.stdout.read(1024*1024):pass
            finally:proc.stdout.close()
            need(proc.wait()==0,'cannot read exported OCI image')
    validate_export(metadata,proof,actual)
    return proof
