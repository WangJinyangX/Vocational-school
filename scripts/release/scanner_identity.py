"""Identity binding for the local maintenance build of the unchanged Trivy release line."""
import hashlib
import datetime
import json
import re

ORIGINAL = {
    'upstream': 'v0.77.0', 'source_commit': '4443afacf0ed5869ea54462418ba06d9aaecdc0d',
    'module_sum': 'h1:B3EW+sy125g++U1Qp6L4WUd1Yw4JKMM1KI7hQxH+oIA=',
    'module_go_mod_sum': 'h1:5WMgMqgGT+eOqlX8euvJPYlBSaQFIHw+6FxlSlLfJV4=',
    'go_archive_sha256': '174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91',
    'x_net_selected':'v0.64.0', 'x_net_sum':'h1:53ifrhEzp+ONK30skBCpjs0ucZyn/eIpWUhqQQjrFNM=',
    'license':'Apache-2.0', 'kind':'local-maintenance-build-not-upstream-binary',
}
# Same released Trivy source; only these independently verified dependency versions are advanced.
PATCHED = {
 'github.com/docker/distribution': ('v2.8.4-0.20260923142519-db037680f2ac+incompatible','h1:MZV42QqVJ2UUb50IV3RUfzozdCevOQTxYoI3IrnBTlg='),
 'github.com/yuin/goldmark': ('v1.7.17','h1:p36OVWwRb246iHxA/U4p8OPEpOTESm4n+g+8t0EE5uA='),
 'go.etcd.io/etcd/api/v3': ('v3.7.5','h1:1Q8bv1g6UHmAWcgBvd0N7UANAry0okh6nom2Ko781ps='),
 'go.etcd.io/etcd/client/pkg/v3': ('v3.7.5','h1:7ic3cBY7yQyYoemmhXKx5IoDDCd0SvU9F3pFUrGZgco='),
 'go.etcd.io/etcd/client/v3': ('v3.7.5','h1:ihR+iurgyFfgkOTJmpPONl2eVB8k0O8DTkyyVZbYGbQ='),
 'go.etcd.io/etcd/pkg/v3': ('v3.7.5','h1:MV5J/VQ5iCLlbR9Sz2UzbMLnbIwARwKjowNNczj4RFk='),
 'go.etcd.io/etcd/server/v3': ('v3.7.5','h1:lmyMIiRN/hSz7PP89g1JvT+rDD77jh/LzZsSEbGDLHM='),
 'go.opentelemetry.io/otel': ('v1.48.0','h1:+B+p9J2Mt8jNFzbQddQzBt5dcwIzjYZVeRE1pPaTI6Y='),
 'go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc': ('v0.24.0','h1:KVZbqtAf5shQAfbcWZsxCRiUhxfLuTfGpwhrn9HoFuE='),
 'go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp': ('v0.24.0','h1:nU6KeHUhxNGvgMS51MRmfJRQibbE/BL60NG7TxKLeZU='),
 'go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc': ('v1.48.0','h1:CKd9RVqqmcLGld85lD3Din44N924BVhSqfChCRhT0N0='),
 'go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp': ('v1.48.0','h1:00w9xOQRiXJHmWbFf1Dzff0PrEln/xzKllXGQszKkkU='),
 'go.opentelemetry.io/otel/exporters/otlp/otlptrace': ('v1.48.0','h1:CuXLX0J8TrokZ6C1XmBYlJgQzVl2GTtMcY5jE23t/hg='),
 'go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc': ('v1.48.0','h1:/OfvskqWS/gpFk8Uoj9uY1eUS3Ib39LR7CXOxp1RS5E='),
 'go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp': ('v1.48.0','h1:VU+LgQ5ZCS4JUr8xFjkSDRHVGgtbP8uKDG1XiQvwFFg='),
 'go.opentelemetry.io/otel/log': ('v1.48.0','h1:End7kfHjTOT7m2aQxasIeXyk03VkGja8OLy/z11DzOw='),
 'go.opentelemetry.io/otel/metric': ('v1.48.0','h1:cnE2xH39/AzZLwuCs5Z8f0y92kdskuAz25cSU+tCXiA='),
 'go.opentelemetry.io/otel/sdk': ('v1.48.0','h1:qlsDCB0xHG2Fp0MRlPAIoK/I7aMKKJJJCbLfY7U7uQI='),
 'go.opentelemetry.io/otel/sdk/log': ('v1.48.0','h1:sZtoUKejhc8aGvNw1xpxA81XP5OP7wCMHHKnbpo7Lo4='),
 'go.opentelemetry.io/otel/sdk/metric': ('v1.48.0','h1:zu7cDV8E+M/ZMSHuG4xXp+mJerzJZ9Gvd9PVqzPPa4s='),
 'go.opentelemetry.io/otel/trace': ('v1.48.0','h1:iHfNaHEbGEuR+KbEI9A53POz65oqZN4Et+QcRma2iGk='),
}
OTEL_FIXED_MOD_SUMS = {
 'go.opentelemetry.io/otel': 'h1:eZOWPvdtyhR+5xJ4z53+JXD94Kb6ulSVbRYF5s3Ez9s=',
 'go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploggrpc': 'h1:YmUDdPAnRg3rWqxuBAzokISBEbqzWpavtn25Cpw3OGM=',
 'go.opentelemetry.io/otel/exporters/otlp/otlplog/otlploghttp': 'h1:z35lW3UxqaqpPkgc3ghOr4Ha2aminOj5bRs1xmzyapg=',
 'go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc': 'h1:qUGkqTDVgaij20bHNImxin2i6N2lGtaJmEtFKrOSRkM=',
 'go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp': 'h1:6cidiC3kozfzjGSrqmP5e3+E98gukxseRiMD4+IZUWU=',
 'go.opentelemetry.io/otel/exporters/otlp/otlptrace': 'h1:OyW2/YjD4TPITIypYuWhLzJ7ko8A9NBPWfxUp36FPr8=',
 'go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc': 'h1:Az3TuNq1sgPO6CMdWq0jyHloxQmWuou1gHr/JV8ieJU=',
 'go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp': 'h1:/XhwmD+kqbGuJZrNYKdkuP6ysLv9FBVfps7XEb4hPCc=',
 'go.opentelemetry.io/otel/log': 'h1:J2AqJn5ckRJ/7/gAyI1tvhuy/kjMuKrbnDZ7mkkHPE8=',
 'go.opentelemetry.io/otel/metric': 'h1:sgzQ/mqhJzbrA2xUtO3Bh7bqoDwZxtuE1tXBJfS9Lhw=',
 'go.opentelemetry.io/otel/sdk': 'h1:FrKDqW0po4chr9XJ48sR8borRbMZ/ym10xrMWQETzFM=',
 'go.opentelemetry.io/otel/sdk/log': 'h1:sK0GNDLXMhBcYaSVBJ4wxCMcBO+bvO4OyARi9zxLPSw=',
 'go.opentelemetry.io/otel/sdk/metric': 'h1:QuH0bjjuGpdityXBrF3+JmVRvyvKRJeCk3NxBgiQzCo=',
 'go.opentelemetry.io/otel/trace': 'h1:bwi5DwkYvU0t4AhGnAkfZ4YJDQosiB0zKnba7+bxvTU=',
}
# Official OTel GHSA affected-version mapping: the historical aggregate tracer
# module is not the newer, separately versioned transport exporter modules.
# All seven exporter modules are upgraded and independently covered above.
# OSV querybatch can still return this exact old aggregate-module advisory for
# 1.48.0 because its conversion drops the published upper version boundary.
# Never classify a different ID/version, or any unproved physical/linked input.
OTEL_TRACE_COORD=('go.opentelemetry.io/otel/exporters/otlp/otlptrace','v1.48.0')
OTEL_TRACE_ID='GHSA-fjhj-hvgg-j937'
OTEL_TRACE_PHYSICAL={'mod': '57c72dc0116eed9e5f18d6044078128583d3f48e933f72143b4802cf64aa7537', 'info': 'a761dd52050d3e9a87100326f289383851217aef2039e8dcf86d9c8e5b2d69da', 'zip': 'afc49b59664cc1654942739d327f2a6982f67bc05a266d7afce5144e0b505488'}
OTEL_TRACE_COMPILED={
    OTEL_TRACE_COORD[0],
    'go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc',
    'go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc'}
OTEL_TRACE_OFFICIAL_SCOPE={
    'ghsa':OTEL_TRACE_ID, 'package':OTEL_TRACE_COORD[0],
    'affectedRange':'>= 1.0.0-RC1, < 1.3.0', 'firstPatchedVersion':None,
    'transportRanges':{'otlptracegrpc':'>= 1.0.0-RC1, < 1.48.0',
                       'otlptracehttp':'>= 1.0.0-RC2, < 1.48.0'},
    'transportFixedVersion':'1.48.0',
    'fixCommit':'46cb0502fa0e4f7f3ace44d9f6bea9f0f24b402c',
    'releaseCommit':'5c813623d675a4e05a21b0c3497b595681dc2de1',
    'reviewedOfficialAdvisorySHA256':'fe0f2f5848fde663381fa2731a652938db1e11cb2e1b3fd903861545c3c68146',
    'reviewedExactSourceProofSHA256':'8a0c62c504b54a3a484cb20c1bb94688fbf4334ac75a16ded50efeaeeace9061'}
OTEL_TRACE_ADVISORY_URL='https://api.github.com/advisories/'+OTEL_TRACE_ID
REMOVED_UNUSED_INDIRECT = {'golang.org/x/crypto/openpgp':'v0.1.0-deprecated'}
# Independently reviewed for this exact local Linux/amd64 scanner source build,
# not a general vulnerability allowlist or an assessment of any Docker service.
# The complete official raw advisory report and graph metadata remain mandatory.
LEGACY_DOCKER_COORD=('github.com/docker/docker','v28.5.2+incompatible')
LEGACY_DOCKER_IDS=tuple(sorted((
    'GHSA-6m9p-4h64-m6vh','GHSA-7cfq-22r6-qp73','GHSA-pxq6-2prw-chj9','GHSA-rg2x-37c3-w2rh',
    'GHSA-vp62-88p7-qqf5','GHSA-x86f-5xw2-fm2r','GO-2026-4883','GO-2026-4887',
    'GO-2026-5617','GO-2026-5668','GO-2026-5746','GO-2026-7067')))
LEGACY_DOCKER_PHYSICAL={'info':'2b6e631e69df7fb00d2f72e4784953926dd639fdde516db1ab0750deb065f81e',
    'mod':'91fd0ed2743da47a21157d0f6b7685932f54a8c363217e6c5bc67cf223ffd822','zip':None}
LEGACY_DOCKER_INCOMING=[['github.com/aquasecurity/testdocker@v0.0.0-20260423080828-99e7cbfdbe56','v28.2.2+incompatible'],
    ['github.com/aquasecurity/trivy','v28.5.2+incompatible'],['github.com/aquasecurity/trivy-kubernetes@v0.9.1','v28.2.2+incompatible']]
MODERN_DOCKER_MODULES={('github.com/moby/moby/api','v1.56.1'),('github.com/moby/moby/client','v0.6.2')}
BUILD = 'scanner-tools'
RUNTIME = 'scanner-runtime'
PROVENANCE = ('source-identity.txt', 'source-archive.json', 'original-go.mod', 'original-go.sum', 'go.mod', 'go.sum',
              'module-downloads.json', 'selected-modules.json', 'module-graph.txt', 'actual-module-zips.txt', 'actual-module-zips-after-audit.txt', 'actual-module-materials.txt', 'actual-module-materials-after-audit.txt', 'openpgp-alternate-modfile-trial.txt', 'compiled-packages.txt', 'test-packages.json', 'build-info.txt', 'LICENSE')
HEX = re.compile(r'[0-9a-f]{64}')
ORIGINAL_MOD_SHA = '530e378bcaf0b598f107d39c5b0bbf76f4316617b45964d7f6f9bdab8c1b9d52'
LICENSE_SHA = 'c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4'


def require(condition, why):
    if not condition: raise ValueError(why)


def digest(data): return hashlib.sha256(data).hexdigest()


def json_stream(raw):
    text=raw.decode('utf-8'); decoder=json.JSONDecoder(); out=[]; i=0
    while i<len(text):
        if text[i].isspace(): i+=1; continue
        item,end=decoder.raw_decode(text,i); require(isinstance(item,dict),'Go module evidence not an object')
        out.append(item); i=end
    require(out,'Go module evidence absent')
    return out


def validate_raw(raw, built_binary_SHA256, runtime_binary_SHA256):
    require(set(raw)==set(PROVENANCE),'scanner provenance files differ')
    require(HEX.fullmatch(built_binary_SHA256) and runtime_binary_SHA256==built_binary_SHA256,'scanner runtime binary differs')
    identity=dict(line.split('=',1) for line in raw['source-identity.txt'].decode().splitlines())
    require(identity==ORIGINAL,'scanner official source or toolchain lock differs')
    archive=json.loads(raw['source-archive.json']);require(set(archive)=={'moduleH1','zipSHA256','zipBytes','files'} and archive['moduleH1']==ORIGINAL['module_sum'] and HEX.fullmatch(archive['zipSHA256']) and type(archive['zipBytes']) is int and archive['zipBytes']>0 and type(archive['files']) is int and archive['files']>100,'actual upstream ZIP identity differs')
    require(digest(raw['original-go.mod'])==ORIGINAL_MOD_SHA and digest(raw['LICENSE'])==LICENSE_SHA and raw['original-go.sum'],'original release/license identity differs')
    for path,version in REMOVED_UNUSED_INDIRECT.items():
        declaration=rb'(?m)^\s*'+re.escape(path.encode())+rb'\s+'+re.escape(version.encode())+rb'\s+// indirect\s*$'
        require(re.search(declaration,raw['original-go.mod']) and not any(path.encode() in raw[n] for n in ('go.mod','module-graph.txt','compiled-packages.txt','test-packages.json','selected-modules.json','build-info.txt')),'unused indirect removal did not match original/actual graph and package scope')
    require(re.search(rb'(?m)^\s*golang.org/x/net\s+v0\.64\.0\s*$',raw['go.mod']), 'selected patched declaration absent')
    require((b'golang.org/x/net v0.64.0 '+ORIGINAL['x_net_sum'].encode()) in raw['go.sum'],'official fixed module checksum absent')
    info=raw['build-info.txt'].decode('utf-8').splitlines()
    require(info and info[0].endswith('go1.27.5'),'actual binary toolchain version differs')
    compiled=[line.split() for line in info if line.strip().startswith('dep\t')]
    require(any(row[:4]==['dep','golang.org/x/net','v0.64.0',ORIGINAL['x_net_sum']] for row in compiled),'actual compiled security dependency differs')
    require(not any(row[1]=='golang.org/x/net' and row[2]!='v0.64.0' for row in compiled),'old compiled dependency remains')
    selected=json_stream(raw['selected-modules.json']); downloads=json_stream(raw['module-downloads.json'])
    require(all(not item.get('Error') for item in selected+downloads),'module resolution reported an error')
    require(any(row.get('Path')=='github.com/aquasecurity/trivy' and row.get('Main') is True for row in selected),'selected project module differs')
    net=[row for row in selected if row.get('Path')=='golang.org/x/net'];require(len(net)==1 and net[0].get('Version')=='v0.64.0' and not net[0].get('Replace'),'selected x/net differs')
    require(any(row.get('Path')=='golang.org/x/net' and row.get('Version')=='v0.64.0' and row.get('Sum')==ORIGINAL['x_net_sum'] for row in downloads),'resolved x/net provenance absent')
    # Every selected versioned module must have a public checksum-database verified downloaded identity.
    # An upstream versioned replacement is permitted only by its actual selected path, version and hashes;
    # local file/path replacements, missing hashes and inconsistent build-info are never accepted.
    h1 = re.compile(r'h1:[A-Za-z0-9+/]{43}=')
    by_path = {row['Path']: row for row in selected}
    require(len(by_path)==len(selected),'duplicate selected module')
    downloaded = {(row['Path'],row['Version']):row for row in downloads}
    require(len(downloaded)==len(downloads),'duplicate resolved module')
    for path,(version,checksum) in PATCHED.items():
        selected_row=by_path.get(path,{})
        require(selected_row.get('Version')==version and not selected_row.get('Replace') and downloaded.get((path,version),{}).get('Sum')==checksum,'reviewed official dependency repair version or checksum differs')
        if path in OTEL_FIXED_MOD_SUMS:
            require(downloaded[(path,version)].get('GoModSum')==OTEL_FIXED_MOD_SUMS[path],'reviewed OTel dependency descriptor checksum differs')
    require(all(h1.fullmatch(row.get('Sum','')) and h1.fullmatch(row.get('GoModSum','')) for row in downloaded.values()),'downloaded module content or go.mod checksum absent')
    for row in selected:
        if row.get('Main'): continue
        actual = row.get('Replace') or row
        key = (actual.get('Path'), actual.get('Version'))
        require(key in downloaded and isinstance(key[1],str) and key[1].startswith('v'),'local or unverified module replacement')
        matched = downloaded[key]
        require(h1.fullmatch(matched.get('Sum','')) and h1.fullmatch(matched.get('GoModSum','')),'resolved module checksum absent')
        for field in ('Sum','GoModSum'):
            if field in actual: require(actual[field]==matched[field],'selected module checksum differs')
    # Inspect the executable's own compiled module metadata and any official versioned replacement.
    for i,line in enumerate(info):
        row=line.split()
        if not row or row[0]!='dep': continue
        require(len(row)>=3 and row[1] in by_path,'compiled module missing from resolved inputs')
        selected_row=by_path[row[1]]
        require(row[2]==selected_row.get('Version'),'compiled selected module version differs')
        if selected_row.get('Replace'):
            replacement=selected_row['Replace']; following=info[i+1].split()
            require(len(following)==4 and following[0]=='=>','compiled replacement not bound')
            module=downloaded[(replacement['Path'],replacement['Version'])]
            require(following[1:]==[replacement['Path'],replacement['Version'],module['Sum']],'compiled replacement identity differs')
        else:
            module=downloaded[(row[1],row[2])]
            require(len(row)==4 and row[3]==module['Sum'],'compiled module checksum differs')
    # Bind every actual test package's module to the verified module graph, including dependencies
    # that never appear in the production binary. Standard-library/test wrapper records remain distinct.
    test_packages=json_stream(raw['test-packages.json']); test_modules=set()
    require(any(p.get('ForTest') or p.get('ImportPath','').endswith('.test') for p in test_packages),'actual Go test package graph missing')
    require(all(p.get('ImportPath') and not p.get('Error') and not p.get('DepsErrors') and not p.get('Incomplete') for p in test_packages),'test package loading failed')
    for p in test_packages:
        module=p.get('Module')
        if module is None:
            require(p.get('Standard') or p.get('Goroot') or p.get('ImportPath','').endswith('.test'),'unidentified Go test package')
            continue
        path=module['Path']; require(path in by_path,'test dependency absent from selected modules')
        chosen=by_path[path];require(module.get('Main',False)==chosen.get('Main',False) and module.get('Version')==chosen.get('Version'),'test module selected version differs')
        if not chosen.get('Main'):
            replacement=module.get('Replace'); expected=chosen.get('Replace')
            require(bool(replacement)==bool(expected) and (not expected or (replacement.get('Path'),replacement.get('Version'))==(expected.get('Path'),expected.get('Version'))),'test module replacement differs')
            actual=expected or chosen;test_modules.add((actual['Path'],actual['Version']))
    packages=raw['compiled-packages.txt'].decode().splitlines();require('github.com/aquasecurity/trivy/cmd/trivy' in packages and len(compiled)>100,'actual scanner compilation coverage incomplete')
    # Independently query the union of all actually resolved/downloaded modules, plus the root,
    # Go standard library and Go toolchain. Do not confuse selected-but-not-linked with runtime.
    coordinates, compiled_coordinates=module_coordinates(raw)
    require(test_modules <= set(coordinates),'test dependency omitted from advisory scope')
    return {'identity':ORIGINAL,'goVersion':'go1.27.5','binarySHA256':built_binary_SHA256,
            'files':{k:digest(v) for k,v in sorted(raw.items())},'selectedModules':len(selected),'compiledModules':len(compiled),'compiledPackages':len(packages),
            'testPackages':len(test_packages),'testModules':len(test_modules),'advisoryCoordinateCount':len(coordinates),
            'advisoryCoordinatesSHA256':coordinate_digest(coordinates),'compiledCoordinatesSHA256':coordinate_digest(compiled_coordinates),'fixedModuleInputs':{name:{'version':v,'sum':h} for name,(v,h) in sorted(PATCHED.items())},'removedUnusedIndirect':REMOVED_UNUSED_INDIRECT,'moduleRolesSHA256':digest(module_roles_bytes(raw))}


def coordinate_digest(rows):
    return digest(json.dumps([list(r) for r in rows],separators=(',',':')).encode())


def module_coordinates(raw):
    selected = json_stream(raw['selected-modules.json']); downloads = json_stream(raw['module-downloads.json'])
    root=('github.com/aquasecurity/trivy','v0.77.0'); standard=('stdlib','v1.27.5'); toolchain=('toolchain','v1.27.5')
    downloaded={(r.get('Path'),r.get('Version')) for r in downloads}
    require(all(isinstance(p,str) and re.fullmatch(r'[A-Za-z0-9._~+/-]+',p) and isinstance(v,str) and re.fullmatch(r'v[A-Za-z0-9.+-]+',v) for p,v in downloaded),'invalid downloaded module coordinate')
    chosen={r['Path']:r.get('Replace') or r for r in selected if not r.get('Main')}
    resolved={(r['Path'],r['Version']) for r in chosen.values()}
    require(resolved <= downloaded,'selected module absent from downloaded inputs')
    compiled=set()
    for line in raw['build-info.txt'].decode().splitlines():
        row=line.split()
        if row and row[0]=='dep':
            r=chosen[row[1]];compiled.add((r['Path'],r['Version']))
    require(compiled <= resolved and len(compiled)>100,'compiled dependency coordinates absent')
    return sorted(downloaded | resolved | {root,standard,toolchain}), sorted(compiled | {standard})


def module_roles_bytes(raw):
    # A public upstream-module-only ledger that separates selected graph, explicit download,
    # actual compiled binary dependencies, and actual tests. Keep requested (possibly superseded)
    # graph edges as evidence; do not count an advisory-only download as a compiled dependency.
    rows,compiled=module_coordinates(raw); test=set(); selected=json_stream(raw['selected-modules.json']); downloaded=json_stream(raw['module-downloads.json']); by_path={r['Path']:r for r in selected}
    for p in json_stream(raw['test-packages.json']):
        item=p.get('Module')
        if item and not item.get('Main'):
            actual=by_path[item['Path']].get('Replace') or by_path[item['Path']];test.add((actual['Path'],actual['Version']))
    sources={(r['Path'],r['Version']) for r in downloaded}; selected_coords={(r.get('Replace',r)['Path'],r.get('Replace',r)['Version']) for r in selected if not r.get('Main')}
    graph={}
    for edge in raw['module-graph.txt'].decode().splitlines():
        parts=edge.split();require(len(parts)==2 and all(re.fullmatch(r'[A-Za-z0-9._~+/@:-]+',p) for p in parts),'invalid public Go module graph edge')
        parent,dependency=parts;name,sep,version=dependency.rpartition('@');require(sep and name and version,'unidentified graph requirement')
        graph.setdefault(name,[]).append((parent,version))
    require(bool(graph),'actual module graph absent')
    # Module cache escape convention of the official Go tooling: uppercase is !lowercase.
    def cache_zip(name,version):
        escape=lambda s: ''.join('!'+c.lower() if 'A'<=c<='Z' else c for c in s)
        return './'+escape(name)+'/@v/'+escape(version)+'.zip'
    require(raw['actual-module-zips-after-audit.txt']==raw['actual-module-zips.txt'],'exhaustive audit changed actual build-cache physical ZIP inputs')
    actual_zips=raw['actual-module-zips.txt'].decode().splitlines()
    require(actual_zips==sorted(set(actual_zips)) and bool(actual_zips) and all(re.fullmatch(r'\./[A-Za-z0-9._!~+/-]+/@v/v[A-Za-z0-9._!+-]+\.zip',p) for p in actual_zips),'actual pre-audit module material inventory absent or malformed')
    require(raw['actual-module-materials-after-audit.txt']==raw['actual-module-materials.txt'],'exhaustive audit changed actual resolver metadata or content')
    materials={}
    for line in raw['actual-module-materials.txt'].decode('ascii').splitlines():
        match=re.fullmatch(r'([a-f0-9]{64})  (\./[A-Za-z0-9._!~+/-]+/@v/v[A-Za-z0-9._!+-]+\.(?:mod|info|zip))',line)
        require(match is not None and match[2] not in materials,'invalid actual physical module metadata/content identity')
        materials[match[2]]=match[1]
    require(list(materials)==sorted(materials) and {x for x in materials if x.endswith('.zip')}==set(actual_zips),'actual metadata/content ZIP ownership differs')
    root=('github.com/aquasecurity/trivy','v0.77.0'); stdlib=('stdlib','v1.27.5')
    require(cache_zip(*root) in actual_zips and all(cache_zip(*row) in actual_zips for row in set(compiled)|test if row!=stdlib),'actual compiled/test source ZIP missing before audit')
    entries=[]
    for n,v in rows:
        actual=(n,v); zip_path=cache_zip(n,v); material=zip_path in actual_zips
        physical={ext:materials.get(zip_path[:-3]+ext) for ext in ('mod','info','zip')}
        entries.append({'path':n,'version':v,'selected':actual in selected_coords or actual==root,'downloaded':actual in sources or actual==root,'presentBeforeExhaustiveAudit':material,'actualPhysicalMetadataAndContentSHA256':physical,'auditOnlyDownload':actual in sources and not material,'compiled':actual in compiled or actual==root,'tested':actual in test or actual in {root,stdlib},'buildTool':actual==('toolchain','v1.27.5'),'incomingRequirements':[list(i) for i in sorted(set(graph.get(n,[])))]})
    return json.dumps({'coordinates':len(entries),'modules':entries,'preAuditZipCount':len(actual_zips)},sort_keys=True,separators=(',',':')).encode()+b'\n'


def legacy_docker_scope_proven(raw):
    """Require the independently reviewed *exact* non-executable input role.

    This is intentionally more precise than ignoring an indirect dependency:
    actual descriptor bytes exist, but production/test packages, the linked
    binary and actual physical source material must not contain this old module.
    The separately acquired audit ZIP is still queried without omission.
    """
    roles=json.loads(module_roles_bytes(raw))['modules'];rows=[r for r in roles if r['path']==LEGACY_DOCKER_COORD[0]]
    if len(rows)!=1:return False
    row=rows[0]
    if ((row['path'],row['version'])!=LEGACY_DOCKER_COORD or
        row['actualPhysicalMetadataAndContentSHA256']!=LEGACY_DOCKER_PHYSICAL or
        row['incomingRequirements']!=LEGACY_DOCKER_INCOMING or
        not (row['selected'] and row['downloaded'] and row['auditOnlyDownload']) or
        any(row[k] for k in ('compiled','tested','buildTool','presentBeforeExhaustiveAudit'))):return False
    # Confirm the exact two upstream legacy-descriptor parents and their current
    # roles rather than accepting unattached edges with the same text.
    parents={r['path']:r for r in roles if r['path'] in ('github.com/aquasecurity/testdocker','github.com/aquasecurity/trivy-kubernetes')}
    if set(parents)!={'github.com/aquasecurity/testdocker','github.com/aquasecurity/trivy-kubernetes'}:return False
    testdocker=parents['github.com/aquasecurity/testdocker'];kubernetes=parents['github.com/aquasecurity/trivy-kubernetes']
    if (testdocker['version']!='v0.0.0-20260423080828-99e7cbfdbe56' or not testdocker['auditOnlyDownload'] or
        testdocker['compiled'] or testdocker['tested'] or testdocker['presentBeforeExhaustiveAudit'] or
        kubernetes['version']!='v0.9.1' or not kubernetes['compiled'] or not kubernetes['presentBeforeExhaustiveAudit'] or kubernetes['tested']):return False
    actual_modern={(r['path'],r['version']) for r in roles if r['compiled'] and r['path'].startswith('github.com/moby/moby/')}
    if actual_modern!=MODERN_DOCKER_MODULES:return False
    prefix=LEGACY_DOCKER_COORD[0]
    def old_package(path):return path==prefix or path.startswith(prefix+'/') or path.startswith(prefix+' ')
    if any(old_package(p) for p in raw['compiled-packages.txt'].decode().splitlines()):return False
    if any(old_package(p['ImportPath']) or old_package((p.get('Module') or {}).get('Path','')) for p in json_stream(raw['test-packages.json'])):return False
    _,compiled=module_coordinates(raw)
    return not any(old_package(p) for p,_ in compiled)


def otel_trace_version_scope_proven(raw):
    """A reviewed affected-version discrepancy, not an unused-code exception."""
    all_roles=json.loads(module_roles_bytes(raw))['modules']
    # Do not hide an additional old module coordinate behind a dict overwrite.
    exact_roles={path:[r for r in all_roles if r['path']==path] for path in OTEL_TRACE_COMPILED}
    if any(len(rows)!=1 for rows in exact_roles.values()):return False
    roles={path:rows[0] for path,rows in exact_roles.items()}
    row=roles[OTEL_TRACE_COORD[0]]
    if ((row.get('path'),row.get('version'))!=OTEL_TRACE_COORD or
        row.get('actualPhysicalMetadataAndContentSHA256')!=OTEL_TRACE_PHYSICAL or
        not all(row.get(k) is True for k in ('selected','downloaded','compiled','presentBeforeExhaustiveAudit')) or
        row.get('auditOnlyDownload') or row.get('buildTool')):return False
    selected={r['Path']:r for r in json_stream(raw['selected-modules.json'])}
    downloads={(r['Path'],r['Version']):r for r in json_stream(raw['module-downloads.json'])}
    linked_rows=[p for line in raw['build-info.txt'].decode().splitlines() if (p:=line.split()) and p[0]=='dep']
    if any(len(p)!=4 for p in linked_rows if p[1] in OTEL_TRACE_COMPILED):return False
    compiled_packages=raw['compiled-packages.txt'].decode().splitlines()
    def owns_package(path, package):
        if package!=path and not package.startswith(path+'/'):return False
        # The independently versioned transport modules are nested paths. Their
        # compiled packages must not satisfy the aggregate module's own scope.
        return not any(other!=path and other.startswith(path+'/') and
                       (package==other or package.startswith(other+'/')) for other in selected)
    # Scope relies on the actual repaired transport modules, not just the
    # historical aggregate package or a declared version detached from build-info.
    for path in OTEL_TRACE_COMPILED:
        version, checksum=PATCHED[path]; chosen=selected.get(path,{})
        if (chosen.get('Version')!=version or chosen.get('Replace') or
            downloads.get((path,version),{}).get('Sum')!=checksum or
            [p for p in linked_rows if p[1]==path]!=[['dep',path,version,checksum]] or
            not any(owns_package(path,p) for p in compiled_packages) or
            not roles[path].get('compiled') or not roles[path].get('presentBeforeExhaustiveAudit')):return False
    return True


def official_otel_scope_matches(proof):
    return (isinstance(proof,dict) and set(proof)=={'endpoint','responseSHA256','scope'} and
            proof.get('endpoint')==OTEL_TRACE_ADVISORY_URL and
            isinstance(proof.get('responseSHA256'),str) and HEX.fullmatch(proof['responseSHA256']) is not None and
            proof.get('scope')==OTEL_TRACE_OFFICIAL_SCOPE)


def validate_binary_inventory(report, kind, raw=None):
    # Trivy 0.77.0 names image binary targets relative to the image root.
    target={BUILD:'opt/scanner/bin/trivy',RUNTIME:'usr/local/bin/trivy'}[kind]
    items=[r for r in report.get('Results',[]) if r.get('Target','').lstrip('/')==target and r.get('Class')=='lang-pkgs' and r.get('Type')=='gobinary']
    require(len(items)==1,'exact rebuilt Trivy binary missing from its full stage scan')
    packages=items[0].get('Packages')
    require(isinstance(packages,list) and len(packages)>100,'Trivy binary dependency inventory incomplete')
    pairs={(p.get('Name'),p.get('Version')) for p in packages}
    require(not any(isinstance(n,str) and (n==LEGACY_DOCKER_COORD[0] or n.startswith(LEGACY_DOCKER_COORD[0]+'/')) for n,_ in pairs),'legacy Docker module unexpectedly present in exact actual binary inventory')
    require(('stdlib','v1.27.5') in pairs and ('golang.org/x/net','v0.64.0') in pairs and ('golang.org/x/net','v0.62.0') not in pairs,'actual scanner Go stdlib or patched module not inventoried')
    if raw is not None:
        _, compiled=module_coordinates(raw)
        require(set(compiled)<=pairs,'compiled module missing from exact Trivy binary scan')
    return {'target':target,'packages':len(packages),'packageCoordinatesSHA256':coordinate_digest(sorted(pairs))}


def validate_summary(summary):
    require(summary['identity']==ORIGINAL and summary['goVersion']=='go1.27.5' and HEX.fullmatch(summary['binarySHA256']),'scanner maintenance identity differs')
    require(set(summary['files'])==set(PROVENANCE) and all(HEX.fullmatch(x) for x in summary['files'].values()),'scanner provenance hashes incomplete')
    require(summary['files']['original-go.mod']==ORIGINAL_MOD_SHA and summary['files']['LICENSE']==LICENSE_SHA,'scanner source/license hash differs')
    require(all(type(summary[k]) is int and summary[k]>100 for k in ('selectedModules','compiledModules','compiledPackages')),'scanner module coverage incomplete')
    require(type(summary['testPackages']) is int and summary['testPackages']>0 and type(summary['testModules']) is int and summary['testModules']>=0,'test dependency evidence absent')
    require(type(summary['advisoryCoordinateCount']) is int and summary['advisoryCoordinateCount']>100 and all(HEX.fullmatch(summary[k]) for k in ('advisoryCoordinatesSHA256','compiledCoordinatesSHA256')),'module advisory identity absent')
    require(HEX.fullmatch(summary['moduleRolesSHA256']) and summary['fixedModuleInputs']=={name:{'version':v,'sum':h} for name,(v,h) in sorted(PATCHED.items())} and summary['removedUnusedIndirect']==REMOVED_UNUSED_INDIRECT,'actual module role or repaired version evidence absent')
    audit=summary['moduleAdvisories'];require(audit['endpoint']=='https://api.osv.dev/v1/querybatch' and audit['coordinates']==summary['advisoryCoordinateCount'] and audit['coordinateSHA256']==summary['advisoryCoordinatesSHA256'] and HEX.fullmatch(audit['rawSHA256']) and type(audit['responsePages']) is int and audit['responsePages']>=(audit['coordinates']+99)//100,'module advisory coverage incomplete')
    disposed=audit['outOfExecutionScopeFindings'];expected=[[*LEGACY_DOCKER_COORD,i] for i in LEGACY_DOCKER_IDS]
    range_disposed=audit['outOfAffectedVersionRangeFindings'];proof=audit['officialVersionRangeProof']
    require((range_disposed==[] and proof is None) or
            (range_disposed==[[*OTEL_TRACE_COORD,OTEL_TRACE_ID]] and official_otel_scope_matches(proof)),
            'exact official affected-version scope proof absent or changed')
    require(disposed in ([],expected) and audit['scopeRoleSHA256']==summary['moduleRolesSHA256'] and audit['unresolvedFindings']==0 and audit['unresolvedFindingCoordinates']==[] and audit['knownFindings']==len(disposed)+len(range_disposed),'unresolved module advisory findings or exact scope evidence absent')
    require(datetime.datetime.fromisoformat(audit['checkedAt']).utcoffset()==datetime.timedelta(0),'module advisory UTC time missing')


def outputs(summary):
    validate_summary(summary)
    return {BUILD:{'/opt/scanner/bin/trivy':summary['binarySHA256'], **{'/opt/scanner/provenance/'+k:v for k,v in summary['files'].items()}},
            RUNTIME:{'/usr/local/bin/trivy':summary['binarySHA256'],'/usr/share/licenses/trivy/LICENSE':summary['files']['LICENSE']}}
