# Windows; starts only a fresh uniquely named PostgreSQL cluster below the new git root.
param([Parameter(Mandatory=$true)][string]$Maven,[switch]$RestoreDrill)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$independentMarker=Join-Path $root 'docs/engineering-plan.md'
if((Split-Path -Leaf $root) -notin @('Vocational-school-independent','Vocational-school') -or !(Test-Path -LiteralPath $independentMarker -PathType Leaf) -or (Get-Content -LiteralPath $independentMarker -Raw) -notmatch '(?m)^Product input: independent product requirements SHA256 3916083D2ADA0AE26B184E3D3A7C327F71CBCDED868D22441B7F7CE394B8A2DB\.' ){throw 'Not the independent checkout'}
foreach($tool in @('FFMPEG_PATH','FFPROBE_PATH','VOC_TEST_FIXTURE_FFMPEG')){
  $path=[Environment]::GetEnvironmentVariable($tool,'Process')
  if([string]::IsNullOrWhiteSpace($path) -or !(Test-Path -LiteralPath $path -PathType Leaf)){throw "Full isolated acceptance requires $tool"}
}
$base=Join-Path $root ('.local/pg-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base | Out-Null
$port=19583
if(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue){throw 'Test port occupied; no service changed'}
$password=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$pwfile=Join-Path $base 'pwfile'
[IO.File]::WriteAllText($pwfile,$password)
$data=Join-Path $base 'data'
& initdb -D $data -U voc_test --auth=scram-sha-256 --pwfile=$pwfile --encoding=UTF8 --locale=C
if($LASTEXITCODE -ne 0){throw 'initdb failed'}
Remove-Item -LiteralPath $pwfile
$log=Join-Path $base 'postgres.log'
& pg_ctl -D $data -l $log -o "-p $port -h 127.0.0.1 -c shared_buffers=48MB -c max_connections=30" -w start
if($LASTEXITCODE -ne 0){throw 'Could not start new isolated test cluster'}
try {
  $env:PGPASSWORD=$password
  & createdb -h 127.0.0.1 -p $port -U voc_test voc_test
  if($LASTEXITCODE -ne 0){throw 'createdb failed'}
  $env:DATABASE_URL="jdbc:postgresql://127.0.0.1:$port/voc_test"
  $env:DATABASE_USER='voc_test'
  $env:DATABASE_PASSWORD=$password
  $env:VOC_INTEGRATION_DATABASE='true'
  $env:MEDIA_ROOT=Join-Path $base 'media'
  Push-Location $root
  try {
    & $Maven -B -ntp "-Dmaven.repo.local=$root/.local/m2" "-DargLine=-Xmx384m" verify
    $result=$LASTEXITCODE
  } finally {Pop-Location}
  if($result -ne 0){throw "Integration verify failed with exit $result"}
  if($RestoreDrill){
    # Both database names below exist exclusively inside the newly created cluster.
    $dump=Join-Path $base 'synthetic.dump'
    & pg_dump -h 127.0.0.1 -p $port -U voc_test -d voc_test -Fc -f $dump
    if($LASTEXITCODE -ne 0){throw 'Synthetic backup failed'}
    & createdb -h 127.0.0.1 -p $port -U voc_test voc_restored
    if($LASTEXITCODE -ne 0){throw 'Restore database create failed'}
    & pg_restore -h 127.0.0.1 -p $port -U voc_test -d voc_restored --exit-on-error $dump
    if($LASTEXITCODE -ne 0){throw 'Synthetic restore failed'}
    $tables=@(& psql -h 127.0.0.1 -p $port -U voc_test -d voc_test -At -c "SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename")
    if($LASTEXITCODE -ne 0 -or $tables.Count -eq 0){throw 'Table inventory failed'}
    $receipt=foreach($table in $tables){
      if($table -notmatch '^[a-z_][a-z0-9_]*$'){throw 'Unexpected table identifier'}
      $sql="SELECT count(*),md5(coalesce(string_agg(to_jsonb(t)::text,E'\\n' ORDER BY to_jsonb(t)::text),'')) FROM public.$table t"
      $source=& psql -h 127.0.0.1 -p $port -U voc_test -d voc_test -At -c $sql
      if($LASTEXITCODE -ne 0){throw 'Source fingerprint failed'}
      $restored=& psql -h 127.0.0.1 -p $port -U voc_test -d voc_restored -At -c $sql
      if($LASTEXITCODE -ne 0 -or $source -ne $restored){throw "Restore mismatch: $table"}
      "$table|$source"
    }
    $receipt | Set-Content -LiteralPath (Join-Path $base 'restore-receipt.txt') -Encoding utf8
    "Validated tables: $($tables.Count)"
    "Synthetic backup SHA256: $((Get-FileHash -LiteralPath $dump -Algorithm SHA256).Hash)"
    "Fingerprint receipt SHA256: $((Get-FileHash -LiteralPath (Join-Path $base 'restore-receipt.txt') -Algorithm SHA256).Hash)"
    $mediaRows=@(& psql -h 127.0.0.1 -p $port -U voc_test -d voc_restored -At -c 'SELECT id,full_sha256,preview_sha256,full_bytes,preview_bytes FROM media_asset ORDER BY id')
    if($LASTEXITCODE -ne 0){throw 'Restored media inventory failed'}
    if($mediaRows.Count -eq 0){Write-Warning 'No synthetic media fixture restored; media recovery gate remains open'}
    else{
      $mediaDest=Join-Path $base 'restored-media'
      New-Item -ItemType Directory -Path $mediaDest|Out-Null
      $mediaReceipt=foreach($row in $mediaRows){
        $r=$row.Split('|');if($r.Count -ne 5){throw 'Restored media metadata malformed'}
        $id=[guid]::Parse($r[0]).ToString();$folder=Join-Path $mediaDest $id;New-Item -ItemType Directory -Path $folder|Out-Null
        foreach($n in @('complete.mp4','preview.mp4')){
          $hash=if($n -eq 'complete.mp4'){$r[1]}else{$r[2]};$length=if($n -eq 'complete.mp4'){[long]$r[3]}else{[long]$r[4]}
          $source=Join-Path $env:MEDIA_ROOT ($id+'/'+$n);$dest=Join-Path $folder $n
          if((Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash -ne $hash -or (Get-Item -LiteralPath $source).Length -ne $length){throw 'Source media fingerprint mismatch'}
          Copy-Item -LiteralPath $source -Destination $dest
          if((Get-FileHash -LiteralPath $dest -Algorithm SHA256).Hash -ne $hash -or (Get-Item -LiteralPath $dest).Length -ne $length){throw 'Restored media fingerprint mismatch'}
          "$id/$n|$length|$hash"
        }
      }
      $mediaReceipt|Set-Content -LiteralPath (Join-Path $base 'restore-media-receipt.txt') -Encoding utf8
      "Validated media files: $($mediaReceipt.Count)"
      "Media receipt SHA256: $((Get-FileHash -LiteralPath (Join-Path $base 'restore-media-receipt.txt') -Algorithm SHA256).Hash)"
    }
  }
} finally {
  Remove-Item Env:PGPASSWORD,Env:DATABASE_PASSWORD,Env:DATABASE_URL,Env:DATABASE_USER,Env:VOC_INTEGRATION_DATABASE,Env:MEDIA_ROOT -ErrorAction SilentlyContinue
  & pg_ctl -D $data -m fast -w stop
}
