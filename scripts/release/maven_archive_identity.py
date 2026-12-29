"""Actual Java archive provenance alongside the original dependency checks.

No application source, configuration, class contents or unrecognized application
paths are exported. All JARs are identified by immutable content; only upstream
artifact marker paths are included for independently checkable origin review.
This inventory describes material, not advisory applicability or a scan waiver.
"""
import hashlib
import io
import json
from pathlib import Path
import re
import zipfile

import scanner_identity as identity
import scanner_module_audit as advisory

LIMIT=160*1024**2
MEMBER_LIMIT=200_000
DEPTH_LIMIT=3
META='META-INF/maven/org.codehaus.plexus/plexus-utils/pom.properties'
VERSION=re.compile(r'[0-9][A-Za-z0-9_.-]{0,60}')
FILEUTILS=re.compile(r'(^|/)FileUtils(?:\$[^/]*)?\.class$')
PLEXUS=re.compile(r'(^|/)plexus/util/')
JAVA_PATH=re.compile(r'[A-Za-z0-9_.$+/-]{1,320}')


def require(ok,message):
    if not ok: raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def public_inputs(resolver,launcher):
    items=[]
    for row in resolver:
        for filename,digest in row['files'].items():
            if filename.endswith('.jar'):
                items.append(('resolver',row['path']+'/'+filename,row['name']+':'+row['version'],digest))
    for row in launcher:
        items.append(('launcher',row['path'],row['coordinate'],row['sha256']))
    require(len(items)==len(set(items)) and bool(items),'missing or duplicate actual Maven archives')
    return sorted(items)


def origin_index(items):
    origins={}
    for role,path,coordinate,digest in items:
        origins.setdefault(digest,set()).add(coordinate)
    return {k:sorted(v) for k,v in origins.items()}


def plexus_metadata(raw):
    require(len(raw)<=16384,'unexpected Plexus Maven metadata size')
    values={}
    for line in raw.decode('latin-1').splitlines():
        line=line.strip()
        if not line or line.startswith(('#','!')) or '=' not in line:continue
        key,value=line.split('=',1)
        if key in ('groupId','artifactId','version'):
            require(key not in values,'duplicate Plexus metadata identity')
            values[key]=value
    require(values.get('groupId')=='org.codehaus.plexus' and values.get('artifactId')=='plexus-utils' and VERSION.fullmatch(values.get('version','')),'unexpected Plexus metadata identity')
    return {'version':values['version'],'metadataSHA256':sha(raw)}


def marker_kind(name):
    if not name.endswith('.class'):return None
    # Multi-release class names retain their package suffix.
    path=re.sub(r'^META-INF/versions/[0-9]+/','',name)
    if path.startswith('org/codehaus/plexus/util/xml/'):return 'plexus-xml'
    if path.startswith('org/codehaus/plexus/util/'):return 'plexus-utils'
    if PLEXUS.search(path):return 'potential-plexus-relocation'
    if FILEUTILS.search(path):return 'same-basename-review'
    return None


def scan(data,origins,*,public,depth=0):
    require(0<len(data)<=LIMIT and depth<=DEPTH_LIMIT,'unexpected actual Maven archive size/depth')
    require(zipfile.is_zipfile(io.BytesIO(data)),'named Maven archive is not a valid ZIP')
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        entries=z.infolist()
        require(bool(entries) and len(entries)<=MEMBER_LIMIT and len({x.filename for x in entries})==len(entries),'ambiguous or incomplete archive members')
        markers=[];metadata=[];nested=[];classes=0
        for member in entries:
            if member.is_dir():continue
            name=member.filename
            require('\\' not in name and not name.startswith('/') and '..' not in name.split('/'),'unsafe archive member path')
            if name.endswith('.class'):
                classes+=1;kind=marker_kind(name)
                if kind:
                    require(0<member.file_size<=16*1024**2,'unexpected class marker size')
                    marker={'kind':kind,'memberPathSHA256':sha(name.encode()),'memberSHA256':sha(z.read(member)),'bytes':member.file_size}
                    if public and JAVA_PATH.fullmatch(name):marker['publicPath']=name
                    markers.append(marker)
            elif name==META or name.endswith('/'+META):
                require(0<member.file_size<=16384,'unexpected Plexus metadata size')
                metadata.append(plexus_metadata(z.read(member)))
            elif name.lower().endswith(('.jar','.zip')):
                require(depth<DEPTH_LIMIT and 0<member.file_size<=LIMIT,'unexamined nested Maven archive')
                body=z.read(member);digest=sha(body);matches=origins.get(digest,[])
                # An application archive's private names remain hashed unless
                # content is independently identified as a public input.
                child={'memberPathSHA256':sha(name.encode()),'sha256':digest,'bytes':len(body),'matchingPublicCoordinates':matches,'inspection':scan(body,origins,public=public or bool(matches),depth=depth+1)}
                if public and JAVA_PATH.fullmatch(name):child['publicPath']=name
                nested.append(child)
        return {'entries':len(entries),'classEntries':classes,'markers':sorted(markers,key=lambda x:x['memberPathSHA256']),'plexusMetadata':sorted(metadata,key=lambda x:(x['version'],x['metadataSHA256'])),'nestedArchives':sorted(nested,key=lambda x:x['memberPathSHA256'])}


def read_archive(path,digest=None):
    require(path.is_file() and not path.is_symlink() and 0<path.stat().st_size<=LIMIT,'unexpected physical archive identity')
    body=path.read_bytes();actual=sha(body)
    require(digest is None or actual==digest,'archive changed after physical dependency inventory')
    return body,actual


def collect(resolver,launcher,resolved,installed,app):
    inputs=public_inputs(resolver,launcher);origins=origin_index(inputs);rows=[]
    for role,path,coordinate,digest in inputs:
        body,actual=read_archive((resolved if role=='resolver' else installed)/path,digest)
        rows.append({'role':role,'path':path,'coordinate':coordinate,'sha256':actual,'bytes':len(body),'inspection':scan(body,origins,public=True)})
    body,digest=read_archive(app)
    report={'schema':'actual-java-archive-inventory-v1','publicArchives':rows,'application':{'sha256':digest,'bytes':len(body),'inspection':scan(body,origins,public=False)}}
    validate(advisory.encode(report),resolver,launcher,digest)
    return advisory.encode(report)


def validate(raw,resolver,launcher,app_sha):
    data=json.loads(raw)
    require(set(data)=={'schema','publicArchives','application'} and data['schema']=='actual-java-archive-inventory-v1','invalid Maven archive inventory schema')
    inputs=public_inputs(resolver,launcher);origins=origin_index(inputs)
    rows=data['publicArchives']
    require([(a['role'],a['path'],a['coordinate'],a['sha256']) for a in rows]==inputs,'actual public archive inventory omits or changes resolver/launcher input')
    counts={'archives':0,'classEntries':0,'markers':0,'applicationNestedArchives':0,'applicationUnboundNestedArchives':0}
    versions=set()
    def size(value):return type(value) is int and 0<value<=LIMIT
    def digest(value):return isinstance(value,str) and bool(identity.HEX.fullmatch(value))
    def record(a,public,depth,application=False):
        require(isinstance(a,dict) and set(a)=={'entries','classEntries','markers','plexusMetadata','nestedArchives'} and depth<=DEPTH_LIMIT,'invalid actual archive inspection')
        require(type(a['entries']) is int and 0<a['entries']<=MEMBER_LIMIT and type(a['classEntries']) is int and 0<=a['classEntries']<=a['entries'],'invalid actual archive counts')
        counts['archives']+=1;counts['classEntries']+=a['classEntries'];counts['markers']+=len(a['markers'])
        require(len(a['markers'])<=a['classEntries'] and len(a['plexusMetadata'])<=a['entries'] and len(a['nestedArchives'])<=a['entries'],'inconsistent archive marker counts')
        for m in a['markers']:
            keys={'kind','memberPathSHA256','memberSHA256','bytes'}
            require(set(m)==keys or (public and set(m)==keys|{'publicPath'}),'private or unexpected class marker field')
            require(m['kind'] in ('plexus-xml','plexus-utils','potential-plexus-relocation','same-basename-review') and digest(m['memberPathSHA256']) and digest(m['memberSHA256']) and size(m['bytes']),'invalid archive class marker')
            if 'publicPath' in m:require(JAVA_PATH.fullmatch(m['publicPath']) and sha(m['publicPath'].encode())==m['memberPathSHA256'] and marker_kind(m['publicPath'])==m['kind'],'public archive marker path differs')
        for m in a['plexusMetadata']:
            require(set(m)=={'version','metadataSHA256'} and VERSION.fullmatch(m['version']) and digest(m['metadataSHA256']),'invalid actual Plexus metadata record');versions.add(m['version'])
        for n in a['nestedArchives']:
            keys={'memberPathSHA256','sha256','bytes','matchingPublicCoordinates','inspection'}
            require(set(n)==keys or (public and set(n)==keys|{'publicPath'}),'private or unexpected nested archive field')
            require(digest(n['memberPathSHA256']) and digest(n['sha256']) and size(n['bytes']) and n['matchingPublicCoordinates']==origins.get(n['sha256'],[]),'nested Maven archive origin differs')
            if 'publicPath' in n:require(JAVA_PATH.fullmatch(n['publicPath']) and sha(n['publicPath'].encode())==n['memberPathSHA256'],'public nested archive path differs')
            if application:counts['applicationNestedArchives']+=1;counts['applicationUnboundNestedArchives']+=not bool(n['matchingPublicCoordinates'])
            record(n['inspection'],public or bool(n['matchingPublicCoordinates']),depth+1,application)
        for group in ('markers','nestedArchives'):
            keys=[x['memberPathSHA256'] for x in a[group]]
            require(keys==sorted(set(keys)),'duplicate or unordered member identity')
    for row in rows:
        require(set(row)=={'role','path','coordinate','sha256','bytes','inspection'} and size(row['bytes']),'unexpected actual upstream archive row')
        record(row['inspection'],True,0)
    app=data['application'];require(set(app)=={'sha256','bytes','inspection'} and app['sha256']==app_sha and size(app['bytes']),'actual application JAR identity differs')
    require(bool(app['inspection']['nestedArchives']),'missing packaged application dependencies')
    record(app['inspection'],False,0,True)
    return {'inventorySHA256':identity.digest(raw),'publicArchiveCount':len(rows),'actualApplicationSHA256':app_sha,'plexusMetadataVersions':sorted(versions),**counts}
