"""Synthetic contract tests for actual Maven input ownership and completeness."""
import base64
import copy
import json
import io
import zipfile
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import maven_stage_identity as m
import scanner_module_audit as a
import maven_archive_identity as archive
import maven_legacy_descriptor_scope as scoped


CORE=[('org.apache.maven.plugins:maven-compiler-plugin','3.16.0'),('org.apache.maven.plugins:maven-resources-plugin','3.5.0'),('org.apache.maven.plugins:maven-surefire-plugin','3.6.1'),('org.springframework.boot:spring-boot-maven-plugin','4.2.1'),('org.apache.maven.shared:maven-shared-utils','3.5.0'),('commons-io:commons-io','2.22.0'),('org.codehaus.plexus:plexus-utils','3.6.1'),('org.apache.maven.plugins:maven-jar-plugin','3.5.1'),('org.apache.commons:commons-compress','1.28.0'),('org.apache.commons:commons-lang3','3.21.0'),('org.codehaus.plexus:plexus-utils','3.6.4'),('org.apache.maven.plugins:maven-shade-plugin','3.6.2'),('org.apache.maven:maven-archiver','3.7.0'),('org.codehaus.plexus:plexus-archiver','4.16.1'),('org.apache.maven.shared:maven-filtering','3.5.1')]


def synthetic_physical(root):
    for name,v in CORE+[(f'example.synthetic:metadata-{i}','1') for i in range(101)]:
        g,artifact=name.split(':');d=root.joinpath(*g.split('.'),artifact,v);d.mkdir(parents=True)
        (d/(artifact+'-'+v+'.pom')).write_text(f'<project><groupId>{g}</groupId><artifactId>{artifact}</artifactId><version>{v}</version></project>')
        if (name,v) in CORE:(d/(artifact+'-'+v+'.jar')).write_bytes(b'Only synthetic test artifact')
    return m.resolver(root,exported=True)


def synthetic_realm():
    def line(plugin,member):
        n,v=member;return 'plugin>'+plugin+'|'+n+':jar:'+v
    rows=[]
    for n,v in [*CORE[:4],CORE[7]]:rows.append(line(n+':'+v,(n,v)))
    for p,member in ((CORE[0],CORE[4]),(CORE[0],CORE[5]),(CORE[1],CORE[6]),(CORE[1],CORE[14]),*[ (CORE[3],m) for m in CORE[8:12]],*[ (CORE[7],m) for m in CORE[12:14]]):
        rows.append(line(p[0]+':'+p[1],member))
    return ('\n'.join(sorted(rows))+'\n').encode()


def synthetic_archive(rows,launcher,jar_sha):
    empty={'entries':1,'classEntries':0,'markers':[],'plexusMetadata':[],'nestedArchives':[]}
    report={'schema':'actual-java-archive-inventory-v1',
            'publicArchives':[{'role':r,'path':p,'coordinate':c,'sha256':h,'bytes':1,'inspection':empty}
                              for r,p,c,h in archive.public_inputs(rows,launcher)],
            'application':{'sha256':jar_sha,'bytes':1,'inspection':empty|{'nestedArchives':[{'memberPathSHA256':'1'*64,'sha256':'2'*64,'bytes':1,'matchingPublicCoordinates':[],'inspection':empty}]}}}
    return a.encode(report)


def maven_fixture(pom_sha,jar_sha,image):
    with tempfile.TemporaryDirectory() as folder:rows=synthetic_physical(Path(folder))
    spec=m.launcher_spec();launcher=[{'path':k,**v} for k,v in sorted(spec['files'].items())]
    coords=m.scope(rows,launcher);pages=[]
    for start in range(0,len(coords),a.BATCH):
        queries=a.queries(coords[start:start+a.BATCH],'Maven')
        pages.append({'queries':queries,'responseBase64':base64.b64encode(json.dumps({'results':[{} for _ in queries]}).encode()).decode()})
    raw=(a.encode(rows),a.encode(launcher),a.encode({'endpoint':a.ENDPOINT,'batchSize':a.BATCH,'checkedAt':'2026-01-01T00:00:00+00:00','coordinateSHA256':m.identity.coordinate_digest(coords),'pages':pages}),synthetic_realm(),synthetic_archive(rows,launcher,jar_sha))
    result=m.summarize(*raw,pom_sha,jar_sha,'candidate-java-tools',image);m.validate_summary(result)
    return result,raw


class ReviewedDescriptorScopeTests(unittest.TestCase):
    def test_distinct_exact_stage_baselines_do_not_inherit(self):
        persistent=scoped.reviewed_spec("verify-persistent")
        browser=scoped.reviewed_spec("verify-browser")
        self.assertEqual(len(persistent["approvedPublicArchives"]),223)
        self.assertEqual(len(browser["approvedPublicArchives"]),216)
        self.assertNotEqual(persistent["resolverInventorySHA256"],browser["resolverInventorySHA256"])
        self.assertEqual(persistent["reviewedApplication"],browser["reviewedApplication"])
        candidate=scoped.reviewed_spec("candidate-java-tools")
        self.assertEqual(candidate["reviewedStage"],"candidate-java-tools")
        self.assertEqual(len(candidate["approvedPublicArchives"]),223)
        self.assertEqual(candidate["reviewedApplication"],persistent["reviewedApplication"])
        self.assertNotEqual(candidate["proofOfIndependentReview"]["artifactId"],persistent["proofOfIndependentReview"]["artifactId"])
        self.assertIn("stageImageID",candidate["proofOfIndependentReview"])
        self.assertIsNone(scoped.reviewed_spec("unknown-stage"))

    def fixture(self):
        # Synthetic identities exercise the binding rules without embedding any
        # archive contents, old implementation, real private report or scanner.
        spec=copy.deepcopy(scoped.reviewed_spec())
        empty={'entries':1,'classEntries':0,'markers':[],'plexusMetadata':[],'nestedArchives':[]}
        rows=[{'role':'resolver','path':f'example/{n}/1/lib-{n}.jar','coordinate':f'example:lib-{n}:1',
               'sha256':scoped.digest(str(n).encode()),'bytes':n+1,'inspection':empty} for n in range(56)]
        children=[{'memberPathSHA256':scoped.digest(('path-'+str(n)).encode()),'sha256':r['sha256'],
                   'bytes':r['bytes'],'matchingPublicCoordinates':[r['coordinate']],'inspection':empty}
                  for n,r in enumerate(rows)]
        app={'sha256':'a'*64,'bytes':100,'inspection':empty|{'nestedArchives':children}}
        rows.append({'role':'resolver','path':'example/build-only/1/build-only-1.jar','coordinate':'example:build-only:1','sha256':'e'*64,'bytes':7,'inspection':empty})
        arcs={'publicArchives':rows,'application':app}
        spec['approvedPublicArchives']=[scoped.row_identity(r) for r in rows]
        spec['reviewedApplication']={'sha256':app['sha256'],'bytes':app['bytes'],
                                     'inspectionSHA256':scoped.object_digest(app['inspection']),
                                     'runtimeLibraries':scoped.bound_libraries(app)}
        resolver=[]
        for d in spec['officialDescriptorInputs']:
            n,v=d['name'],d['version'];resolver.append({'name':n,'version':v,'files':{n.split(':')[1]+'-'+v+'.pom':d['pomSHA256']}})
        realm=('\n'.join(spec['actualPlexusClassRealmEntries']+['plugin>example:build-only:1|example:dependency:jar:1'])+'\n').encode()
        launcher_raw=a.encode([])
        spec['resolverInventorySHA256']=scoped.object_digest(resolver)
        spec['launcherInventorySHA256']=scoped.digest(launcher_raw)
        spec['classRealmSHA256']=scoped.digest(realm)
        spec['proofOfIndependentReview']['archiveInventorySHA256']=scoped.object_digest(arcs)
        return spec,resolver,arcs,realm,launcher_raw

    def test_only_exact_original_match_and_reviewed_actual_material_can_be_scoped(self):
        spec,rows,arcs,realm,launcher_raw=self.fixture()
        self.assertTrue(scoped.prove(spec,rows,scoped.digest(launcher_raw),arcs,realm,spec['projectPomSHA256'],arcs['application']['sha256'],'verify-persistent'))
        coordinates=[scoped.FINDING[:2]]
        def advisory_raw(ids):
            q=a.queries(coordinates,'Maven')
            page={'queries':q,'responseBase64':base64.b64encode(json.dumps({'results':[{'vulns':[{'id':i} for i in ids]}]}).encode()).decode()}
            return a.encode({'endpoint':a.ENDPOINT,'batchSize':a.BATCH,'checkedAt':'2026-01-01T00:00:00+00:00','coordinateSHA256':m.identity.coordinate_digest(coordinates),'pages':[page]})
        def classify(ids,physical=rows,actual=arcs,actual_realm=realm,stage='verify-persistent'):
            archive_summary={'inventorySHA256':scoped.object_digest(actual),'actualApplicationSHA256':actual['application']['sha256'],'publicArchiveCount':len(actual['publicArchives'])}
            with patch.object(scoped,'reviewed_spec',return_value=spec):
                return scoped.classify(coordinates,advisory_raw(ids),a.encode(physical),launcher_raw,a.encode(actual),actual_realm,spec['projectPomSHA256'],actual['application']['sha256'],stage,archive_summary)
        report=classify([scoped.FINDING[2]])
        self.assertEqual(report['knownFindings'],1)
        self.assertEqual(report['outOfExecutionScopeFindings'],[list(scoped.FINDING)])
        self.assertEqual(report['unresolvedFindings'],0)
        self.assertIsNotNone(report['scopeProof'])
        self.assertEqual(classify([scoped.FINDING[2],'GHSA-synthetic-other'])['unresolvedFindings'],2)
        self.assertEqual(classify(['GHSA-synthetic-unknown'])['outOfExecutionScopeFindings'],[])
        self.assertEqual(classify([])['unresolvedFindings'],0)
        altered=copy.deepcopy(rows)
        old=next(x for x in altered if (x['name'],x['version'])==scoped.FINDING[:2]);old['files']['plexus-utils-3.6.0.jar']='2'*64
        self.assertEqual(classify([scoped.FINDING[2]],physical=altered)['unresolvedFindings'],1)
        altered=copy.deepcopy(rows)
        old=next(x for x in altered if (x['name'],x['version'])==scoped.FINDING[:2]);old['files']['plexus-utils-3.6.0.pom']='3'*64
        self.assertEqual(classify([scoped.FINDING[2]],physical=altered)['unresolvedFindings'],1)
        altered=copy.deepcopy(arcs);altered['publicArchives'][0]['sha256']='4'*64
        self.assertEqual(classify([scoped.FINDING[2]],actual=altered)['unresolvedFindings'],1)
        altered=copy.deepcopy(arcs);altered['application']['sha256']='5'*64
        self.assertEqual(classify([scoped.FINDING[2]],actual=altered)['unresolvedFindings'],1)
        altered=copy.deepcopy(arcs);altered['application']['inspection']['nestedArchives'].pop()
        self.assertEqual(classify([scoped.FINDING[2]],actual=altered)['unresolvedFindings'],1)
        altered=copy.deepcopy(arcs);removed=altered['publicArchives'].pop()
        self.assertEqual(removed['coordinate'],'example:build-only:1')
        self.assertEqual(len(altered['application']['inspection']['nestedArchives']),56)
        self.assertEqual(classify([scoped.FINDING[2]],actual=altered)['unresolvedFindings'],1)
        altered=copy.deepcopy(arcs);altered['publicArchives'].append(altered['publicArchives'][0])
        self.assertEqual(classify([scoped.FINDING[2]],actual=altered)['unresolvedFindings'],1)
        self.assertEqual(classify([scoped.FINDING[2]],actual_realm=realm.replace(b'plugin>example:build-only:1|example:dependency:jar:1\n',b''))['unresolvedFindings'],1)
        for nonreviewed in ('verify-browser','candidate-java-tools'):
            self.assertEqual(classify([scoped.FINDING[2]],stage=nonreviewed)['unresolvedFindings'],1)
        self.assertEqual(classify([scoped.FINDING[2]],actual_realm=realm.replace(b':jar:4.0.3',b':jar:3.6.0'))['unresolvedFindings'],1)

    def test_scope_summary_cannot_lose_original_finding_or_use_unbound_proof(self):
        summary,raw=maven_fixture('a'*64,'b'*64,'sha256:'+'c'*64)
        invalid=copy.deepcopy(summary)
        invalid['advisories']['knownFindings']=1
        with self.assertRaises(ValueError):m.validate_summary(invalid)
        invalid=copy.deepcopy(summary)
        invalid['advisories']['scopeProof']={'invented':True}
        with self.assertRaises(ValueError):m.validate_summary(invalid)


class MavenStageTests(unittest.TestCase):
    def test_direct_archive_and_nested_upstream_identity_without_application_paths(self):
        def jar(items):
            f=io.BytesIO()
            with zipfile.ZipFile(f,'w') as z:
                for k,v in items.items():z.writestr(k,v)
            return f.getvalue()
        official=jar({'META-INF/maven/org.codehaus.plexus/plexus-utils/pom.properties':b'groupId=org.codehaus.plexus\nartifactId=plexus-utils\nversion=3.6.1\n',
                      'org/codehaus/plexus/util/FileUtils.class':b'synthetic class marker only'})
        ref={archive.sha(official):['org.codehaus.plexus:plexus-utils:3.6.1']}
        app=jar({'BOOT-INF/classes/example/private/FileUtils.class':b'synthetic application marker only','BOOT-INF/lib/any.jar':official})
        result=archive.scan(app,ref,public=False)
        self.assertEqual(result['markers'][0]['kind'],'same-basename-review')
        self.assertNotIn('publicPath',result['markers'][0])
        nested=result['nestedArchives'][0]
        self.assertNotIn('publicPath',nested)
        self.assertEqual(nested['matchingPublicCoordinates'],ref[nested['sha256']])
        self.assertEqual(nested['inspection']['plexusMetadata'][0]['version'],'3.6.1')
        self.assertEqual(nested['inspection']['markers'][0]['publicPath'],'org/codehaus/plexus/util/FileUtils.class')
        self.assertNotIn(b'example/private',a.encode(result))
        self.assertRaises(ValueError,archive.scan,jar({'missed.jar':b'not a real archive'}),{},public=False)

    def test_archive_receipt_cannot_omit_actual_material_or_change_parent_identity(self):
        summary,raw=maven_fixture('a'*64,'b'*64,'sha256:'+'c'*64)
        self.assertEqual(summary['archiveInventory']['applicationUnboundNestedArchives'],1)
        item=json.loads(raw[4]);item['publicArchives'].pop()
        with self.assertRaises(ValueError):m.summarize(*raw[:4],a.encode(item),'a'*64,'b'*64,'candidate-java-tools','sha256:'+'c'*64)
        item=json.loads(raw[4]);item['application']['sha256']='d'*64
        with self.assertRaises(ValueError):m.summarize(*raw[:4],a.encode(item),'a'*64,'b'*64,'candidate-java-tools','sha256:'+'c'*64)

    def test_old_cache_missing_pom_wrong_coordinate_or_classpath_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);rows=synthetic_physical(root)
            self.assertGreater(m.classrealm(synthetic_realm(),rows)['entries'],4)
            with self.assertRaises(ValueError):m.classrealm(synthetic_realm().replace(b'commons-io:jar:2.22.0',b'commons-io:jar:2.11.0'),rows)
            with self.assertRaises(ValueError):m.classrealm(synthetic_realm().replace(b'commons-lang3:jar:3.21.0',b'commons-lang3:jar:3.16.0'),rows)
            with self.assertRaises(ValueError):m.marker(('a'*64+'\n').encode(),'b'*64)
            p=root/'org/apache/maven/shared/maven-shared-utils/3.5.0/maven-shared-utils-3.5.0.pom';p.unlink()
            with self.assertRaises(ValueError):m.resolver(root,exported=True)
            p.write_text('<project><groupId>org.apache.wrong</groupId><artifactId>maven-shared-utils</artifactId><version>3.5.0</version></project>')
            with self.assertRaises(ValueError):m.resolver(root,exported=True)

    def test_complete_physical_coordinates_and_original_advisory_coverage(self):
        summary,raw=maven_fixture('a'*64,'b'*64,'sha256:'+'c'*64)
        self.assertEqual(summary['resolverCoordinates'],len(CORE)+101);self.assertEqual(summary['launcherFiles'],51)
        self.assertGreater(summary['advisories']['coordinates'],len(CORE)+101)
        missing=json.loads(raw[2]);missing['pages'][0]['queries'].pop()
        with self.assertRaises(ValueError):m.summarize(raw[0],raw[1],a.encode(missing),raw[3],raw[4],'a'*64,'b'*64,'candidate-java-tools','sha256:'+'c'*64)
        change=summary.copy();change['advisories']=summary['advisories']|{'knownFindings':1}
        with self.assertRaises(ValueError):m.validate_summary(change)
        bad=json.loads(raw[0]);bad=[r for r in bad if r['name']!='org.apache.maven.shared:maven-shared-utils']
        with self.assertRaises(ValueError):m.summarize(a.encode(bad),raw[1],raw[2],raw[3],raw[4],'a'*64,'b'*64,'candidate-java-tools','sha256:'+'c'*64)


if __name__=='__main__':unittest.main()
