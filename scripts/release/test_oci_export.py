import gzip
import io
import json
import tarfile
import unittest

import oci_export as o


def fixture():
    raw=b'only a synthetic layer';stored=gzip.compress(raw,mtime=0);layers=[o.sha(raw)]
    config=json.dumps({'os':'linux','architecture':'amd64','rootfs':{'diff_ids':layers}}).encode()
    descriptor=lambda b:{'digest':o.sha(b),'size':len(b)}
    manifest=json.dumps({'schemaVersion':2,'config':descriptor(config),'layers':[descriptor(stored)]}).encode()
    index=json.dumps({'schemaVersion':2,'manifests':[descriptor(manifest)|{'platform':{'os':'linux','architecture':'amd64'}}]}).encode()
    outer=json.dumps({'schemaVersion':2,'manifests':[descriptor(index)]}).encode();root=o.sha(index)
    files={'index.json':outer,**{'blobs/sha256/'+o.sha(b)[7:]:b for b in [config,manifest,index,stored]}}
    return files,{'containerimage.digest':root,'containerimage.descriptor':descriptor(index)},root,layers,o.sha(config)


def archive(files):
    f=io.BytesIO()
    with tarfile.open(fileobj=f,mode='w') as tf:
        for name,data in files.items():
            item=tarfile.TarInfo(name);item.size=len(data);tf.addfile(item,io.BytesIO(data))
    f.seek(0);return f


class ExportTests(unittest.TestCase):
    def test_index_only_requires_actual_root_platform_config_and_layer_bytes(self):
        files,metadata,root,layers,config=fixture()
        proof=o.bind_archive(archive(files),metadata,root,layers)
        self.assertEqual(proof['config'],config);o.validate_export(metadata,proof,root)
        self.assertEqual(o.bind_archive(archive(files),metadata,config,layers)['config'],config)
        with self.assertRaises(ValueError):o.bind_archive(archive(files),metadata,root,['sha256:'+'b'*64])
        with self.assertRaises(ValueError):o.bind_archive(archive(files),{'containerimage.digest':'sha256:'+'a'*64},root,layers)
        with self.assertRaises(ValueError):o.bind_archive(archive(files),metadata,'sha256:'+'c'*64,layers)
        corrupt=files.copy();blob=next(k for k,v in files.items() if v.startswith(b'\x1f\x8b'));corrupt[blob]+=b'not the stored layer'
        with self.assertRaises(ValueError):o.bind_archive(archive(corrupt),metadata,root,layers)
        missing=files.copy();del missing[blob]
        with self.assertRaises(ValueError):o.bind_archive(archive(missing),metadata,root,layers)

    def test_direct_config_requires_exact_inspect_identity(self):
        _,metadata,_,layers,config=fixture();metadata['containerimage.config.digest']=config
        proof=o.bind_export('synthetic:unused',metadata,{'Id':config,'Os':'linux','Architecture':'amd64','RootFS':{'Layers':layers}})
        self.assertEqual(proof['kind'],'direct-config')
        with self.assertRaises(ValueError):o.validate_export(metadata,proof,'sha256:'+'b'*64)


if __name__=='__main__':unittest.main()
