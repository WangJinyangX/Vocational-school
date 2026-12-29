"""Identity binding for the local maintenance build of the unchanged Trivy release line."""
import hashlib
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
BUILD = 'scanner-tools'
RUNTIME = 'scanner-runtime'
PROVENANCE = ('source-identity.txt', 'source-archive.json', 'original-go.mod', 'original-go.sum', 'go.mod', 'go.sum',
              'module-downloads.json', 'selected-modules.json', 'compiled-packages.txt', 'build-info.txt', 'LICENSE')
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
    packages=raw['compiled-packages.txt'].decode().splitlines();require('github.com/aquasecurity/trivy/cmd/trivy' in packages and len(compiled)>100,'actual scanner compilation coverage incomplete')
    return {'identity':ORIGINAL,'goVersion':'go1.27.5','binarySHA256':built_binary_SHA256,
            'files':{k:digest(v) for k,v in sorted(raw.items())},'selectedModules':len(selected),'compiledModules':len(compiled),'compiledPackages':len(packages)}


def validate_summary(summary):
    require(summary['identity']==ORIGINAL and summary['goVersion']=='go1.27.5' and HEX.fullmatch(summary['binarySHA256']),'scanner maintenance identity differs')
    require(set(summary['files'])==set(PROVENANCE) and all(HEX.fullmatch(x) for x in summary['files'].values()),'scanner provenance hashes incomplete')
    require(summary['files']['original-go.mod']==ORIGINAL_MOD_SHA and summary['files']['LICENSE']==LICENSE_SHA,'scanner source/license hash differs')
    require(all(type(summary[k]) is int and summary[k]>100 for k in ('selectedModules','compiledModules','compiledPackages')),'scanner module coverage incomplete')


def outputs(summary):
    validate_summary(summary)
    return {BUILD:{'/opt/scanner/bin/trivy':summary['binarySHA256'], **{'/opt/scanner/provenance/'+k:v for k,v in summary['files'].items()}},
            RUNTIME:{'/usr/local/bin/trivy':summary['binarySHA256'],'/usr/share/licenses/trivy/LICENSE':summary['files']['LICENSE']}}
