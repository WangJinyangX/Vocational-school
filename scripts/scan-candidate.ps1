# Local candidate only. Four public Trivy database files must be verified independently.
param([Parameter(Mandatory=$true)][string]$DbRoot,
      [Parameter(Mandatory=$true)][string]$DbMetadataSha256,
      [Parameter(Mandatory=$true)][string]$DbSha256,
      [Parameter(Mandatory=$true)][string]$JavaMetadataSha256,
      [Parameter(Mandatory=$true)][string]$JavaDbSha256,
      [string]$Project='vocschool-independent-candidate-20261224')
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$independentMarker=Join-Path $root 'docs/engineering-plan.md'
if((Split-Path -Leaf $root) -notin @('Vocational-school-independent','Vocational-school') -or !(Test-Path -LiteralPath $independentMarker -PathType Leaf) -or (Get-Content -LiteralPath $independentMarker -Raw) -notmatch '(?m)^Product input: independent product requirements SHA256 3916083D2ADA0AE26B184E3D3A7C327F71CBCDED868D22441B7F7CE394B8A2DB\.' ){throw 'Not the independent checkout'}
if($Project -notmatch '^vocschool-independent-candidate-[0-9]+$'){throw 'Not independent candidate'}
$tool='aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36'
$receipts=Join-Path $root ('.local/audit/trivy-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $receipts|Out-Null
$required=@(
   @{name='db/metadata.json';sha=$DbMetadataSha256},
   @{name='db/trivy.db';sha=$DbSha256},
   @{name='java-db/metadata.json';sha=$JavaMetadataSha256},
   @{name='java-db/trivy-java.db';sha=$JavaDbSha256})
$mounts=@()
foreach($file in $required){
 $src=(Resolve-Path -LiteralPath (Join-Path $DbRoot $file.name)).Path.Replace('\','/')
 $hash=(Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash
 if($hash -ne $file.sha){throw "Public database checksum mismatch: $($file.name)"}
 "$($file.name) SHA256=$hash"
 $mounts+=@('--mount',"type=bind,source=$src,target=/cache/$($file.name),readonly")
}
foreach($name in @('db/metadata.json','java-db/metadata.json')){
 $m=Get-Content -LiteralPath (Join-Path $DbRoot $name) -Raw|ConvertFrom-Json
 if([DateTimeOffset]::Parse($m.NextUpdate) -le [DateTimeOffset]::UtcNow){throw "Public database is stale: $name"}
}
$toolId=docker image inspect --format '{{.Id}}' $tool
if($LASTEXITCODE -ne 0){throw 'Verified Trivy image is absent; acquire official pinned digest separately'}
"Scanner image=$toolId"
$commit=(git -C $root rev-parse HEAD).Trim()
if(git -C $root status --porcelain){throw 'Source tree is not clean'}
$archive=Join-Path $receipts 'source.tar'
git -C $root archive --format=tar --output=$archive $commit
if($LASTEXITCODE -ne 0){throw 'Source archive failed'}
$srcDir=Join-Path $receipts 'source'
New-Item -ItemType Directory -Path $srcDir|Out-Null
tar.exe -xf $archive -C $srcDir
if($LASTEXITCODE -ne 0){throw 'Could not extract clean tracked source'}
$receiptMount=$receipts.Replace('\','/')
$sourceMount=$srcDir.Replace('\','/')
$common=@('run','--rm','--network','none')+$mounts+@('--mount',"type=bind,source=$receiptMount,target=/receipts")
$flags=@('--cache-dir','/cache','--cache-backend','memory','--skip-db-update','--skip-java-db-update','--offline-scan','--timeout','8m','--format','json','--exit-code','1')
$failed=$false
function CheckReceipt([string]$name,[int]$status){
 $f=Join-Path $receipts ($name+'.json')
 if(!(Test-Path -LiteralPath $f)){throw "No scanner report for $name (exit=$status)"}
 $r=Get-Content -LiteralPath $f -Raw|ConvertFrom-Json
 if(!$r.Results){throw "No result records for $name"}
 $v=@($r.Results|ForEach-Object {$_.Vulnerabilities}|Where-Object {$_}).Count
 $s=@($r.Results|ForEach-Object {$_.Secrets}|Where-Object {$_}).Count
 $m=@($r.Results|ForEach-Object {$_.Misconfigurations}|Where-Object {$_ -and $_.Status -eq 'FAIL'}).Count
 "$name status=$status vulnerabilities=$v secrets=$s failedMisconfigurations=$m reportSHA256=$((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash)"
 if($status -ne 0 -or $v+$s+$m -gt 0){$script:failed=$true}
}
& docker @common --mount "type=bind,source=$sourceMount,target=/source,readonly" $tool fs @flags --include-dev-deps --skip-check-update --scanners vuln,secret,misconfig --output /receipts/source.json /source
CheckReceipt 'source' $LASTEXITCODE
$images=@(
 @{name='api';image="$Project-api";own=$true},
 @{name='web';image="$Project-web";own=$true},
 @{name='db';image="$Project-db";own=$true})
foreach($item in $images){
 $inspect=(docker image inspect $item.image|ConvertFrom-Json)[0]
 if(!$inspect -or $LASTEXITCODE -ne 0){throw "Candidate image unavailable: $($item.name)"}
 if($item.own -and $inspect.Config.Labels.'org.opencontainers.image.revision' -ne $commit){throw "Image source revision mismatch: $($item.name)"}
 "$($item.name) imageID=$($inspect.Id)"
 $tar=Join-Path $receipts ($item.name+'.tar')
 docker image save --output $tar $item.image
 if($LASTEXITCODE -ne 0){throw "Image export failed: $($item.name)"}
 $tarMount=$tar.Replace('\','/')
 "Image archive SHA256=$((Get-FileHash -LiteralPath $tar -Algorithm SHA256).Hash)"
 & docker @common --mount "type=bind,source=$tarMount,target=/image.tar,readonly" $tool image @flags --scanners vuln,secret --output "/receipts/$($item.name).json" --input /image.tar
 CheckReceipt $item.name $LASTEXITCODE
}
if($failed){exit 2}
