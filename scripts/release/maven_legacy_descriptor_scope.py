"""Exact independent-review boundary for one old, non-executed Maven descriptor.

The original public advisory is retained. This is not a POM filter or a
scanner exception. Each actual stage must prove all its current JARs are
the exact reviewed bytes, actual loaded realms contain the maintained code,
and its complete actual application object has the reviewed 56 libraries.
Any new or changed material, finding, or missing proof is unresolved.
"""
import hashlib
import json
from pathlib import Path

import scanner_module_audit as advisory

SPEC=Path(__file__).with_name('maven-reviewed-plexus-descriptor-scope-v1.json')
SPEC_SHA='b0284b32c871657261683eab8d3fa72c36aee8ad1b3ebf708bf6fb1d8de33376'
BROWSER_SPEC=Path(__file__).with_name('maven-reviewed-plexus-descriptor-browser-v1.json')
BROWSER_SPEC_SHA='ed6476a2e29df7bd13809ac7c9f4a5350189c9d1e60421bd70dc90d1cdd15645'
CANDIDATE_SPEC=Path(__file__).with_name('maven-reviewed-plexus-descriptor-candidate-v1.json')
CANDIDATE_SPEC_SHA='23bb813e8aca0e7215796bef8622032ea32e8bd6461d3e9914d3289ff71949f0'
SPECS={'verify-persistent':(SPEC,SPEC_SHA,223),'verify-browser':(BROWSER_SPEC,BROWSER_SPEC_SHA,216),'candidate-java-tools':(CANDIDATE_SPEC,CANDIDATE_SPEC_SHA,223)}
FINDING=('org.codehaus.plexus:plexus-utils','3.6.0','GHSA-6fmv-xxpf-w3cw')
DESCRIPTOR_SHA='6138300481471c7fe6aeb115f912961f886e1a46ee9c2bd2841b65184824da28'
RUNTIME_COUNT=56


def require(ok,message):
    if not ok:raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def object_digest(obj):
    return digest(advisory.encode(obj))


def reviewed_spec(stage='verify-persistent'):
    if stage not in SPECS:return None
    path,expected_sha,count=SPECS[stage];raw=path.read_bytes()
    require(digest(raw)==expected_sha,'reviewed precise Maven scope input differs')
    value=json.loads(raw)
    require(value['schema']=='vocschool-reviewed-plexus-descriptor-scope-v1' and value['originalFinding']==list(FINDING) and value['reviewedStage']==stage and len(value['approvedPublicArchives'])==count and len(value['reviewedApplication']['runtimeLibraries'])==RUNTIME_COUNT,'reviewed precise Maven scope input incomplete')
    require(len(value['officialDescriptorInputs'])==4 and len(value['actualPlexusClassRealmEntries'])==4,'reviewed descriptor or realm identities incomplete')
    if stage=='candidate-java-tools':
        # Retain the separate actual candidate review provenance. The *current*
        # stage image ID is independently bound to the current Bake graph by
        # candidate collection, promotion and sealed raw revalidation; it may
        # differ after a source/metadata-only commit without changing the
        # actual reviewed Maven input bytes.
        p=value['proofOfIndependentReview']
        require(p['originalCoordinates']==371 and p['originalKnownFindings']==1 and
                p['stageImageID'].startswith('sha256:') and len(p['stageImageID'])==71 and
                len(p['sourceCommit'])==40 and all(len(p[k])==64 for k in
                ('buildGraphSHA256','buildDefinitionSHA256','buildMetadataSHA256',
                 'sealedManifestSHA256','originalStageSummarySHA256','originalAdvisoryReportSHA256')),
                'separate actual candidate review provenance incomplete')
    return value


def row_identity(row):
    return {k:row[k] for k in ('role','path','coordinate','sha256','bytes')}|{'inspectionSHA256':object_digest(row['inspection'])}


def bound_libraries(application):
    return [{k:n[k] for k in ('memberPathSHA256','sha256','bytes')} for n in application['inspection']['nestedArchives']]


def prove(spec,resolver,launcher_sha,archive,realm,pom_sha,jar_sha,stage):
    if (stage!=spec['reviewedStage'] or pom_sha!=spec['projectPomSHA256'] or object_digest(resolver)!=spec['resolverInventorySHA256'] or
        launcher_sha!=spec['launcherInventorySHA256'] or digest(realm)!=spec['classRealmSHA256'] or
        object_digest(archive)!=spec['proofOfIndependentReview']['archiveInventorySHA256']):return False
    rows={(r['name'],r['version']):r for r in resolver}
    if len(rows)!=len(resolver):return False
    old=rows.get(FINDING[:2])
    if old is None or old['files']!={'plexus-utils-3.6.0.pom':DESCRIPTOR_SHA}:return False
    # The exact upstream resources/shade/filtering POM descriptors explain the
    # original physical metadata resolution. Do not accept a generic POM-only
    # record with a different official identity.
    for expected in spec['officialDescriptorInputs']:
        key=(expected['name'],expected['version']);row=rows.get(key)
        filename=key[0].split(':')[1]+'-'+key[1]+'.pom'
        if row is None or row['files'].get(filename)!=expected['pomSHA256']:return False
    actual_plexus=[x for x in realm.decode('ascii').splitlines() if ':plexus-utils:' in x]
    if actual_plexus!=spec['actualPlexusClassRealmEntries']:return False
    # Do not inherit the denominator from another actual stage. All present
    # JARs, path/coordinate/hash/inspection and the entire unique set must equal
    # this stage's independently reviewed baseline. A different legitimate
    # stage requires its own actual separately reviewed complete baseline.
    allowed=[object_digest(r) for r in spec['approvedPublicArchives']]
    current=archive['publicArchives'];observed=[object_digest(row_identity(r)) for r in current]
    if len(allowed)!=len(set(allowed)) or len(observed)!=len(set(observed)) or len(observed)!=len(allowed) or set(observed)!=set(allowed):return False
    app=archive['application'];reference=spec['reviewedApplication']
    if (app['sha256']!=jar_sha or app['sha256']!=reference['sha256'] or app['bytes']!=reference['bytes'] or
        object_digest(app['inspection'])!=reference['inspectionSHA256']):return False
    actual_libraries=bound_libraries(app)
    if actual_libraries!=reference['runtimeLibraries'] or len(actual_libraries)!=RUNTIME_COUNT or len({n['sha256'] for n in actual_libraries})!=RUNTIME_COUNT:return False
    if app['inspection']['markers'] or app['inspection']['plexusMetadata']:return False
    # Require current physical source objects for all actual application nested
    # hashes, including Boot jarmode tools which is itself nested in an actual
    # public loader-tools JAR. Old evidence alone cannot establish this.
    physical=set()
    def visit(inspect):
        for item in inspect['nestedArchives']:
            physical.add(item['sha256']);visit(item['inspection'])
    for row in current:
        physical.add(row['sha256']);visit(row['inspection'])
    return {v['sha256'] for v in actual_libraries}<=physical


def proof_fields(spec,resolver_sha,launcher_sha,archive_summary,realm_sha,pom_sha,stage):
    return {'reviewedSpecSHA256':SPECS[stage][1],'reviewedEvidence':spec['proofOfIndependentReview'],
            'exactFinding':list(FINDING),'descriptorSHA256':DESCRIPTOR_SHA,'projectPomSHA256':pom_sha,
            'reviewedStage':stage,'actualResolverInventorySHA256':resolver_sha,'actualLauncherInventorySHA256':launcher_sha,'actualArchiveInventorySHA256':archive_summary['inventorySHA256'],
            'actualClassRealmSHA256':realm_sha,'actualApplicationSHA256':archive_summary['actualApplicationSHA256'],
            'matchedActualPublicArchives':archive_summary['publicArchiveCount'],'matchedActualRuntimeLibraries':RUNTIME_COUNT}


def classify(coordinates,advisory_raw,resolver_raw,launcher_raw,archive_raw,realm_raw,pom_sha,jar_sha,stage,archive_summary):
    report,findings=advisory._validated_coordinates(coordinates,'Maven',advisory_raw)
    disposed=set();proof=None
    # If there is ANY other original match, changed identity or missing proof,
    # the stage remains blocked. Preserve the complete original advisory pages.
    if findings=={FINDING}:
        spec=reviewed_spec(stage)
        if spec is not None and digest(resolver_raw)==spec['resolverInventorySHA256'] and prove(spec,json.loads(resolver_raw),digest(launcher_raw),json.loads(archive_raw),realm_raw,pom_sha,jar_sha,stage):
            disposed={FINDING}
            proof=proof_fields(spec,digest(resolver_raw),digest(launcher_raw),archive_summary,digest(realm_raw),pom_sha,stage)
    unresolved=findings-disposed
    report.update(outOfExecutionScopeFindings=[list(x) for x in sorted(disposed)],
                  unresolvedFindingCoordinates=[list(x) for x in sorted(unresolved)],
                  unresolvedFindings=len(unresolved),scopeProof=proof)
    return report


def validate_summary(summary):
    a=summary['advisories'];disposed=a['outOfExecutionScopeFindings']
    require(disposed in ([],[list(FINDING)]) and a['unresolvedFindings']==0 and a['unresolvedFindingCoordinates']==[] and a['knownFindings']==len(disposed),'unresolved Maven advisory findings; exact non-executed descriptor not proved')
    if disposed:
        spec=reviewed_spec(summary['stage']);archive=summary['archiveInventory']
        require(spec is not None,'no independent exact baseline for this actual stage')
        require(summary['stage']==spec['reviewedStage'] and summary['pomSHA256']==spec['projectPomSHA256'] and summary['appJarSHA256']==spec['reviewedApplication']['sha256'] and archive['actualApplicationSHA256']==summary['appJarSHA256'] and archive['applicationNestedArchives']==RUNTIME_COUNT and archive['publicArchiveCount']==len(spec['approvedPublicArchives']) and archive['inventorySHA256']==spec['proofOfIndependentReview']['archiveInventorySHA256'] and summary['resolverInventorySHA256']==spec['resolverInventorySHA256'] and summary['launcherInventorySHA256']==spec['launcherInventorySHA256'] and summary['classRealm']['sha256']==spec['classRealmSHA256'],'Maven exact reviewed stage material boundary changed')
        require(a['scopeProof']==proof_fields(spec,summary['resolverInventorySHA256'],summary['launcherInventorySHA256'],archive,summary['classRealm']['sha256'],summary['pomSHA256'],summary['stage']),'actual same-stage Maven scope receipt differs')
    else:
        require(a['scopeProof'] is None,'unexpected scope evidence without original match')
