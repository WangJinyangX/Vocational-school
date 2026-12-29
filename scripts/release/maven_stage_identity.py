"""Physical Maven resolver and launcher inputs, independently from the deliverable JAR."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from xml.etree import ElementTree as ET
import scanner_identity as identity
import scanner_module_audit as advisory
import maven_archive_identity as archive
import maven_legacy_descriptor_scope as descriptor_scope

SPEC=Path(__file__).with_name('maven-launcher-3.10.3.json')
SPEC_SHA='03cf2497431ec5d7f1f5cf0414660cd833827a88c08f98654e0dc2d094d9a2de'
COMPONENT=re.compile(r'[A-Za-z0-9_+.-]{1,160}')
RAW_FILES=('maven-resolver-inventory.json','maven-launcher-inventory.json','maven-module-advisories.json','maven-classrealm.txt','maven-archive-inventory.json')


def require(ok,message):
    if not ok:raise ValueError(message)


def digest_file(path):
    with path.open('rb') as stream:return hashlib.file_digest(stream,'sha256').hexdigest()


def regular(path,directory=False):
    i=path.lstat()
    require(not stat.S_ISLNK(i.st_mode) and not getattr(i,'st_file_attributes',0)&getattr(stat,'FILE_ATTRIBUTE_REPARSE_POINT',0) and (stat.S_ISDIR(i.st_mode) if directory else stat.S_ISREG(i.st_mode) and i.st_nlink==1),'invalid actual Maven input type')
    return i


def valid(p):return bool(COMPONENT.fullmatch(p)) and p not in ('.','..') and not p.startswith('.') and not p.endswith('.')


def parse_pom(path,relative):
    require(0<regular(path).st_size<=2*1024**2,'invalid physical Maven POM size')
    raw=path.read_bytes();require(b'<!DOCTYPE' not in raw.upper() and b'<!ENTITY' not in raw.upper(),'unsafe Maven POM declaration')
    project=ET.fromstring(raw);require(project.tag in ('project','{http://maven.apache.org/POM/4.0.0}project'),'invalid Maven POM root')
    ns=project.tag.removesuffix('project')
    def one(node,name,text=False):
        children=node.findall(ns+name) if node is not None else []
        require(len(children)<=1,'ambiguous POM coordinate field')
        if not children:return None
        if not text:return children[0]
        require(not list(children[0]),'nonliteral coordinate field');return (children[0].text or '').strip()
    parent=one(project,'parent');props=one(project,'properties')
    def resolve(value):
        require(isinstance(value,str),'missing Maven coordinate')
        def expand(match):
            result=one(props,match.group(1),True);require(result is not None and '${' not in result,'unverified coordinate property');return result
        result=re.sub(r'\$\{([A-Za-z0-9_.-]+)\}',expand,value);require(valid(result),'invalid Maven coordinate');return result
    group=one(project,'groupId',True) or one(parent,'groupId',True);version=one(project,'version',True) or one(parent,'version',True)
    actual=(resolve(group),resolve(one(project,'artifactId',True)),resolve(version));expected=('.'.join(relative.parts[:-3]),relative.parts[-3],relative.parts[-2])
    require(actual==expected,'physical POM mismatches actual Maven cache coordinate')


def resolver(root,*,exported=False):
    regular(root,True); records={};count=0
    for path in sorted(root.rglob('*')):
        if path.is_dir():regular(path,True);continue
        regular(path)
        if path.suffix not in ('.pom','.jar'):
            require(not exported,'unexpected material in explicitly exported resolver');continue
        rel=path.relative_to(root);require(len(rel.parts)>=4 and all(valid(x) for x in rel.parts) and all('.' not in x for x in rel.parts[:-3]),'invalid physical resolver path')
        group,artifact,version=('.'.join(rel.parts[:-3]),rel.parts[-3],rel.parts[-2]);prefix=artifact+'-'+version
        require(path.stem==prefix or (path.suffix=='.jar' and path.stem.startswith(prefix+'-')),'unexpected actual Maven artifact filename')
        key=(group+':'+artifact,version);record=records.setdefault(key,{'name':key[0],'version':version,'path':rel.parent.as_posix(),'files':{}})
        require(rel.name not in record['files'],'duplicate Maven actual artifact')
        if path.suffix=='.pom':parse_pom(path,rel)
        record['files'][rel.name]=digest_file(path);count+=1
    require(count>100 and len(records)>100,'incomplete physical Maven dependency input inventory')
    require(all(any(n.endswith('.pom') for n in x['files']) for x in records.values()),'actual resolver has artifacts without coordinate POM')
    require(any(k[0]=='org.apache.maven.plugins:maven-compiler-plugin' for k in records) and any(k[0]=='org.apache.maven.plugins:maven-surefire-plugin' for k in records),'actual build/test plugin inputs missing')
    return [records[k] for k in sorted(records)]


def launcher_spec():
    raw=SPEC.read_bytes();require(identity.digest(raw)==SPEC_SHA,'official Maven launcher inventory differs');spec=json.loads(raw)
    require(len(spec['files'])==51 and spec['distribution']['sha512']=='008350813d96c3c8acfb9aab794f4ee6604d6834a48b313201a4dbd37836b65b1a116dd1f70a6352155fd9cde0296574beb00ee74e9d3484ecd233932d298fe9','official Maven distribution identity differs')
    return spec


def launcher(root):
    regular(root,True);found={}
    for dirname in ('boot','lib'):
        folder=root/dirname;regular(folder,True)
        for path in sorted(folder.rglob('*')):
            if path.is_dir():regular(path,True);continue
            regular(path)
            if path.suffix=='.jar':found[path.relative_to(root).as_posix()]=digest_file(path)
    spec=launcher_spec();require(found=={k:v['sha256'] for k,v in spec['files'].items()},'actual Maven launcher Boot/lib JARs differ from fixed official archive')
    return [{'path':k,**v} for k,v in sorted(spec['files'].items())]


def scope(resolver_rows,launcher_rows):
    keys=[]
    for row in resolver_rows:
        name=row['name'];version=row['version'];parts=name.split(':')
        require(len(parts)==2 and all(valid(x) for x in parts) and valid(version),'invalid actual Maven coordinate')
        g,a=parts;expected='/'.join(g.split('.')+[a,version]);require(row['path']==expected,'resolver path differs')
        files=row['files'];prefix=a+'-'+version;require(isinstance(files,dict) and prefix+'.pom' in files and all(valid(n) and identity.HEX.fullmatch(h) and (n in {prefix+'.pom',prefix+'.jar'} or (n.startswith(prefix+'-') and n.endswith('.jar'))) for n,h in files.items()),'incomplete or unknown actual resolver material')
        keys.append((name,version))
    require(keys==sorted(set(keys)) and len(keys)>100 and sum(len(r['files']) for r in resolver_rows)>100 and any(k[0]=='org.apache.maven.plugins:maven-compiler-plugin' for k in keys) and any(k[0]=='org.apache.maven.plugins:maven-surefire-plugin' for k in keys),'incomplete actual resolver coverage')
    spec=launcher_spec();require(launcher_rows==[{'path':k,**v} for k,v in sorted(spec['files'].items())],'actual launcher records differ from official identity')
    launch=[]
    for row in launcher_rows:
        g,a,v=row['coordinate'].split(':');require(valid(g) and valid(a) and valid(v),'invalid launcher coordinate');launch.append((g+':'+a,v))
    return sorted(set(keys)|set(launch))


def marker(raw,expected):require(identity.HEX.fullmatch(expected) and raw==(expected+'\n').encode('ascii'),'old Maven resolver cache POM does not match exact source')


def classrealm(raw,records):
    known={(r['name'],r['version']):r['files'] for r in records}; realms={}
    lines=raw.decode('ascii').splitlines();require(lines and lines==sorted(set(lines)), 'missing or duplicate actual class realm coordinates')
    for row in lines:
        realm,sep,member=row.partition('|');require(sep=='|' and realm.startswith('plugin>'),'invalid actual Maven class realm')
        plugin=realm.removeprefix('plugin>').split(':');parts=member.split(':')
        require(len(plugin)==3 and len(parts) in (4,5) and all(valid(x) for x in plugin+parts),'invalid actual plugin/classpath coordinate')
        name=parts[0]+':'+parts[1];version=parts[-1];kind=parts[2];classifier=parts[3] if len(parts)==5 else None
        require(kind in ('jar','maven-plugin','bundle','test-jar'),'unexpected actual plugin dependency artifact kind')
        filename=parts[1]+'-'+version+('-'+classifier if classifier else '')+'.jar'
        require((name,version) in known and filename in known[(name,version)],'actual plugin classpath dependency missing from physical resolver')
        realms.setdefault(':'.join(plugin),set()).add((name,version))
    def selected(plugin,name,v):
        matches=[deps for realm,deps in realms.items() if realm.startswith(plugin+':')]
        require(len(matches)==1 and {(k,ver) for k,ver in matches[0] if k==name}=={(name,v)},'unexpected actual selected build plugin dependency')
    selected('org.apache.maven.plugins:maven-compiler-plugin','org.apache.maven.shared:maven-shared-utils','3.5.0')
    selected('org.apache.maven.plugins:maven-compiler-plugin','commons-io:commons-io','2.22.0')
    selected('org.apache.maven.plugins:maven-resources-plugin','org.codehaus.plexus:plexus-utils','3.6.1')
    selected('org.apache.maven.plugins:maven-resources-plugin','org.apache.maven.shared:maven-filtering','3.5.1')
    selected('org.springframework.boot:spring-boot-maven-plugin','org.apache.commons:commons-compress','1.28.0')
    selected('org.springframework.boot:spring-boot-maven-plugin','org.apache.commons:commons-lang3','3.21.0')
    selected('org.springframework.boot:spring-boot-maven-plugin','org.codehaus.plexus:plexus-utils','3.6.4')
    selected('org.springframework.boot:spring-boot-maven-plugin','org.apache.maven.plugins:maven-shade-plugin','3.6.2')
    selected('org.apache.maven.plugins:maven-jar-plugin','org.apache.maven:maven-archiver','3.7.0')
    selected('org.apache.maven.plugins:maven-jar-plugin','org.codehaus.plexus:plexus-archiver','4.16.1')
    require(any(x.startswith('org.apache.maven.plugins:maven-surefire-plugin:') for x in realms) and any(x.startswith('org.springframework.boot:spring-boot-maven-plugin:') for x in realms),'actual test or packaging plugin class realm missing')
    return {'realms':len(realms),'entries':len(lines),'sha256':identity.digest(raw)}


def summarize(resolver_raw,launcher_raw,advisory_raw,realm_raw,archive_raw,pom_sha,jar_sha,stage,stage_image):
    records=json.loads(resolver_raw); launch=json.loads(launcher_raw); rows=scope(records,launch)
    require(identity.HEX.fullmatch(pom_sha) and identity.HEX.fullmatch(jar_sha) and stage in ('candidate-java-tools','verify-persistent','verify-browser'),'invalid actual Maven build identity')
    require((stage=='candidate-java-tools' and re.fullmatch(r'sha256:[0-9a-f]{64}',stage_image or '')) or (stage!='candidate-java-tools' and stage_image is None),'invalid actual Maven stage image')
    archive_summary=archive.validate(archive_raw,records,launch,jar_sha)
    return {'stage':stage,'stageImageID':stage_image,'pomSHA256':pom_sha,'appJarSHA256':jar_sha,'resolverFiles':sum(len(r['files']) for r in records),'resolverCoordinates':len(records),'launcherFiles':len(launch),'resolverJars':sum(n.endswith('.jar') for r in records for n in r['files']),'archiveInventory':archive_summary,'resolverInventorySHA256':identity.digest(resolver_raw),'launcherInventorySHA256':identity.digest(launcher_raw),'launcherSpecSHA256':SPEC_SHA,'classRealm':classrealm(realm_raw,records),'advisories':descriptor_scope.classify(rows,advisory_raw,resolver_raw,launcher_raw,archive_raw,realm_raw,pom_sha,jar_sha,stage,archive_summary)}


def validate_summary(s):
    require(s['stage'] in ('candidate-java-tools','verify-persistent','verify-browser') and all(identity.HEX.fullmatch(s[k]) for k in ('pomSHA256','appJarSHA256','resolverInventorySHA256','launcherInventorySHA256')) and s['launcherSpecSHA256']==SPEC_SHA,'Maven stage proof identity absent')
    require(type(s['resolverFiles']) is int and type(s['resolverCoordinates']) is int and s['resolverFiles']>=s['resolverCoordinates']>100 and s['launcherFiles']==51,'Maven actual full coverage missing')
    realm=s['classRealm'];require(type(realm['realms']) is int and realm['realms']>=4 and type(realm['entries']) is int and realm['entries']>=4 and identity.HEX.fullmatch(realm['sha256']),'Maven plugin classpath proof incomplete')
    arc=s['archiveInventory'];require(identity.HEX.fullmatch(arc['inventorySHA256']) and arc['actualApplicationSHA256']==s['appJarSHA256'] and type(s['resolverJars']) is int and 0<s['resolverJars']<=s['resolverFiles'] and arc['publicArchiveCount']==s['resolverJars']+s['launcherFiles'] and arc['archives']>arc['publicArchiveCount'] and arc['applicationNestedArchives']>0 and 0<=arc['applicationUnboundNestedArchives']<=arc['applicationNestedArchives'],'actual Java archive proof incomplete')
    a=s['advisories'];require(a['endpoint']==advisory.ENDPOINT and s['resolverCoordinates']<=a['coordinates']<=s['resolverCoordinates']+s['launcherFiles'] and a['responsePages']>=(a['coordinates']+99)//100 and type(a['knownFindings']) is int and a['knownFindings']>=0 and all(identity.HEX.fullmatch(a[k]) for k in ('rawSHA256','coordinateSHA256')),'Maven full advisory coverage incomplete')
    descriptor_scope.validate_summary(s)


def collect(resolved,installed,out,realm_raw,pom_sha,app_jar,stage,stage_image=None,exported=False):
    resolver_rows=resolver(resolved,exported=exported); launcher_rows=launcher(installed); rows=scope(resolver_rows,launcher_rows)
    rr=advisory.encode(resolver_rows); lr=advisory.encode(launcher_rows)
    classrealm(realm_raw,resolver_rows)
    for name,raw in ((RAW_FILES[0],rr),(RAW_FILES[1],lr),(RAW_FILES[3],realm_raw)):
        with (out/name).open('xb') as f:f.write(raw)
    advisory.collect_coordinates(rows,'Maven',out/RAW_FILES[2])
    regular(app_jar)
    jar_sha=digest_file(app_jar)
    archive_raw=archive.collect(resolver_rows,launcher_rows,resolved,installed,app_jar)
    with (out/RAW_FILES[4]).open('xb') as f:f.write(archive_raw)
    result=summarize(rr,lr,(out/RAW_FILES[2]).read_bytes(),realm_raw,archive_raw,pom_sha,jar_sha,stage,stage_image)
    with (out/'maven-stage-identity.json').open('xb') as f:f.write(advisory.encode(result))
    print('ACTUAL_MAVEN_STAGE',json.dumps(result,sort_keys=True),flush=True)
    validate_summary(result)
    return result


def host():
    parser=argparse.ArgumentParser();parser.add_argument('--resolver',type=Path,required=True);parser.add_argument('--launcher',type=Path,required=True);parser.add_argument('--output',type=Path,required=True);parser.add_argument('--kind',choices=('verify-persistent','verify-browser'),required=True);parser.add_argument('--realm',type=Path,required=True);args=parser.parse_args()
    root=Path(__file__).resolve().parents[2];r=args.resolver.resolve();out=args.output.resolve();temp=Path(os.environ['RUNNER_TEMP']).resolve()
    require(r==(root/'.local/m2').resolve() and r.is_relative_to(root) and out.parent==temp and not out.exists() and args.launcher.resolve().is_relative_to(temp),'only isolated Verify input/output paths')
    out.mkdir(mode=0o700)
    require(args.realm.resolve().parent==temp,'only isolated actual Maven class realm receipt')
    regular(args.realm);collect(r,args.launcher.resolve(),out,args.realm.read_bytes(),digest_file(root/'pom.xml'),root/'target/vocschool.jar',args.kind)


if __name__=='__main__':host()
