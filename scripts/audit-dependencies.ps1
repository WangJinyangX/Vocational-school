# Read-only inventory of actual independent JAR and locked public front-end dependencies.
param([switch]$QueryOSV,[switch]$Detailed)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$independentMarker=Join-Path $root 'docs/engineering-plan.md'
if((Split-Path -Leaf $root) -notin @('Vocational-school-independent','Vocational-school') -or !(Test-Path -LiteralPath $independentMarker -PathType Leaf) -or (Get-Content -LiteralPath $independentMarker -Raw) -notmatch '(?m)^Product input: independent product requirements SHA256 3916083D2ADA0AE26B184E3D3A7C327F71CBCDED868D22441B7F7CE394B8A2DB\.' ){throw 'Not the independent checkout'}
$report=Join-Path $root '.local/audit'
New-Item -ItemType Directory -Path $report -Force|Out-Null
$jar=Join-Path $root 'target/vocschool.jar'
$roots=@((Join-Path $root '.local/m2'),(Join-Path $report 'material'))
$index=@{}
foreach($base in $roots){
 if(!(Test-Path -LiteralPath $base)){continue}
 foreach($f in Get-ChildItem -LiteralPath $base -Recurse -File -Filter '*.jar'){
  if(!$index.ContainsKey($f.Name)){$index[$f.Name]=[System.Collections.Generic.List[object]]::new()}
  $index[$f.Name].Add([pscustomobject]@{file=$f.FullName;base=$base})
 }
}
Add-Type -AssemblyName System.IO.Compression.FileSystem
$archive=[IO.Compression.ZipFile]::OpenRead($jar)
$components=[System.Collections.Generic.List[object]]::new()
try{
 # The executable name is stable, so check that it was built for this POM before auditing its libraries.
 $project=([xml](Get-Content -LiteralPath (Join-Path $root 'pom.xml') -Raw)).project
 $metadata=$archive.GetEntry("META-INF/maven/$($project.groupId)/$($project.artifactId)/pom.properties")
 if(!$metadata){throw 'Missing application Maven coordinates in executable JAR'}
 $reader=[IO.StreamReader]::new($metadata.Open())
 try{$properties=ConvertFrom-StringData $reader.ReadToEnd()}finally{$reader.Dispose()}
 if($properties.version -cne $project.version){throw 'Executable JAR version differs from pom.xml. Rebuild before auditing.'}
 foreach($e in $archive.Entries|Where-Object {$_.FullName -match '^BOOT-INF/lib/[^/]+\.jar$'}){
  $sha=[Security.Cryptography.SHA256]::Create();$stream=$e.Open()
  try{$hash=[Convert]::ToHexString($sha.ComputeHash($stream))}finally{$stream.Dispose();$sha.Dispose()}
  $name=[IO.Path]::GetFileName($e.FullName);$candidates=@()
  if($index.ContainsKey($name)){
   foreach($candidate in $index[$name]){
    if((Get-FileHash -LiteralPath $candidate.file -Algorithm SHA256).Hash -eq $hash){
     $relative=[IO.Path]::GetRelativePath($candidate.base,$candidate.file).Replace('\','/')
     $parts=$relative.Split('/')
     if($parts.Length -lt 4){throw "Invalid Maven path: $name"}
     $group=$parts[0..($parts.Length-4)] -join '.'
     $artifact=$parts[$parts.Length-3];$version=$parts[$parts.Length-2]
     $candidates+=[pscustomobject]@{gav=($group+':'+$artifact);version=$version;file=$candidate.file}
    }
   }
  }
  if($candidates.Count -eq 0){throw "No official binary correspondence: $name"}
  $coordinates=@($candidates|ForEach-Object {$_.gav+':'+$_.version}|Sort-Object -Unique)
  if($coordinates.Count -ne 1){throw "Ambiguous Maven coordinate: $name"}
  $selected=$candidates[0]
  $nested=[IO.Compression.ZipFile]::OpenRead($selected.file)
  try{$legal=@($nested.Entries|Where-Object {$_.FullName -match '(?i)(^|/)(LICENSE|LICENCE|NOTICE|COPYING|COPYRIGHT)([._-][^/]*)?$'}|Select-Object -ExpandProperty FullName)}finally{$nested.Dispose()}
  $pom=[IO.Path]::ChangeExtension($selected.file,'.pom')
  $licenses=@()
  if(Test-Path -LiteralPath $pom){$doc=[xml](Get-Content -LiteralPath $pom -Raw);$licenses=@($doc.project.licenses.license|ForEach-Object {$_.name})}
  $components.Add([pscustomobject]@{ecosystem='Maven';name=$selected.gav;version=$selected.version;sha256=$hash;entry=$e.FullName;legalEntries=$legal;pomLicenses=$licenses})
 }
}finally{$archive.Dispose()}
$lock=Get-Content -LiteralPath (Join-Path $root 'web/package-lock.json') -Raw|ConvertFrom-Json -AsHashtable
foreach($key in $lock.packages.Keys){
 if(!$key){continue}
 $v=$lock.packages[$key]
 if(!$v.version){throw "Missing locked version: $key"}
 $name=($key -split 'node_modules/')[-1]
 if($v.resolved -notmatch '^https://registry\.npmjs\.org/' -or !$v.integrity){throw "Non-registry or unverified npm lock: $name"}
 $components.Add([pscustomobject]@{ecosystem='npm';name=$name;version=$v.version;entry=$key;integrity=$v.integrity;license=$v.license;resolved=$v.resolved;dev=$v.dev;optional=$v.optional})
}
$components|ConvertTo-Json -Depth 6|Set-Content -LiteralPath (Join-Path $report 'dependency-inventory.json') -Encoding utf8
$components|Group-Object ecosystem|Select-Object Name,Count
"JAR_SHA256=$((Get-FileHash -LiteralPath $jar -Algorithm SHA256).Hash)"
"INVENTORY_SHA256=$((Get-FileHash -LiteralPath (Join-Path $report 'dependency-inventory.json') -Algorithm SHA256).Hash)"
if($QueryOSV){
 # Only public package coordinates and versions, not source code or project/user identifiers.
 $unique=@($components|Sort-Object ecosystem,name,version -Unique)
 $results=[System.Collections.Generic.List[object]]::new()
 for($start=0;$start -lt $unique.Count;$start+=50){
  $end=[Math]::Min($unique.Count-1,$start+49)
  $group=@($unique[$start..$end])
  $body=@{queries=@($group|ForEach-Object {@{package=@{ecosystem=$_.ecosystem;name=$_.name};version=$_.version}})}|ConvertTo-Json -Depth 6 -Compress
  $response=Invoke-RestMethod -Uri 'https://api.osv.dev/v1/querybatch' -Method Post -ContentType 'application/json' -Body $body -TimeoutSec 45
  if($response.results.Count -ne $group.Count){throw 'OSV response did not cover all query items'}
  for($i=0;$i -lt $group.Count;$i++){
   $row=$group[$i];$item=$response.results[$i]
   if($item.next_page_token){throw 'OSV pagination required; do not claim complete response'}
   $results.Add([pscustomobject]@{ecosystem=$row.ecosystem;name=$row.name;version=$row.version;ids=@($item.vulns|ForEach-Object {$_.id}|Where-Object {$_})})
  }
 }
 $results|ConvertTo-Json -Depth 5|Set-Content -LiteralPath (Join-Path $report 'osv-result.json') -Encoding utf8
 $affected=@($results|Where-Object {$_.ids.Count -gt 0})
 "OSV checked=$($results.Count), affectedCoordinates=$($affected.Count)"
 if($Detailed){$affected|Select-Object ecosystem,name,version,@{n='Advisories';e={$_.ids -join ','}}}
 "OSV_RECEIPT_SHA256=$((Get-FileHash -LiteralPath (Join-Path $report 'osv-result.json') -Algorithm SHA256).Hash)"
 if($affected.Count -gt 0){exit 2}
}
