# Windows; starts only a fresh uniquely named PostgreSQL cluster below the new git root.
param([Parameter(Mandatory=$true)][string]$Maven,[switch]$RestoreDrill)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'test-workspace.ps1')
Assert-SchoolProject $root
foreach($tool in @('FFMPEG_PATH','FFPROBE_PATH','VOC_TEST_FIXTURE_FFMPEG')){
  $path=[Environment]::GetEnvironmentVariable($tool,'Process')
  if([string]::IsNullOrWhiteSpace($path) -or !(Test-Path -LiteralPath $path -PathType Leaf)){throw "Full isolated acceptance requires $tool"}
}
$base=Join-Path $root ('.local/pg-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base | Out-Null
$savedEnvironment=@{}
foreach($name in @('DATABASE_PASSWORD','DATABASE_URL','DATABASE_USER','MEDIA_ROOT','PGPASSWORD','VOC_INTEGRATION_DATABASE')){$savedEnvironment[$name]=[Environment]::GetEnvironmentVariable($name)}
try {
$port=19583
if(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue){throw 'Test port occupied; no service changed'}
$password=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$pwfile=Join-Path $base 'pwfile'
[IO.File]::WriteAllText($pwfile,$password)
$data=Join-Path $base 'data'
& initdb -D $data -U voc_test --auth=scram-sha-256 --pwfile=$pwfile --encoding=UTF8 --locale=C
if($LASTEXITCODE -ne 0){throw 'initdb failed'}
[IO.File]::WriteAllText($pwfile,'')
Start-SchoolTestCluster $data 19583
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
    $started=[DateTime]::UtcNow
    & $Maven -B -ntp "-Dmaven.repo.local=$root/.local/m2" "-DargLine=-Xmx384m" verify
    $result=$LASTEXITCODE
  } finally {Pop-Location}
  if($result -ne 0){throw "Integration verify failed with exit $result"}
  $reports=Join-Path $root 'target/surefire-reports'
  if(Get-ChildItem -LiteralPath $reports -Filter 'TEST-*.xml' | Where-Object LastWriteTimeUtc -lt $started){
    throw 'Stale Surefire results. Recycle the previous test output before running verification.'
  }
  & python (Join-Path $PSScriptRoot 'verify_results.py') backend $reports
  if($LASTEXITCODE -ne 0){throw 'Incomplete backend tests'}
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
    $mediaRows=@(& psql -h 127.0.0.1 -p $port -U voc_test -d voc_restored -At -c "SELECT id::text||'/complete.'||lower(full_format),full_sha256,full_bytes FROM media_asset UNION ALL SELECT id::text||'/preview.mp4',preview_sha256,preview_bytes FROM media_asset WHERE preview_sha256 IS NOT NULL UNION ALL SELECT 'covers/'||id::text||'.png',sha256,bytes FROM course_cover_asset ORDER BY 1")
    if($LASTEXITCODE -ne 0){throw 'Restored media inventory failed'}
    if($mediaRows.Count -eq 0){throw 'No synthetic media fixture restored; media recovery gate remains open'}
    else{
      $mediaDest=Join-Path $base 'restored-media'
      New-Item -ItemType Directory -Path $mediaDest|Out-Null
      $mediaReceipt=foreach($row in $mediaRows){
        $r=$row.Split('|')
        if($r.Count -ne 3 -or $r[0] -notmatch '^([0-9a-f-]{36}/(complete\.(mp4|webm)|preview\.mp4)|covers/[0-9a-f-]{36}\.png)$'){throw 'Invalid restored media'}
        $source=Join-Path $env:MEDIA_ROOT $r[0]
        $dest=Join-Path $mediaDest $r[0]
        New-Item -ItemType Directory -Path (Split-Path $dest) -Force|Out-Null
        Copy-Item -LiteralPath $source -Destination $dest
        foreach($file in @($source,$dest)){
          if((Get-FileHash -LiteralPath $file).Hash -ne $r[1] -or (Get-Item -LiteralPath $file).Length -ne [long]$r[2]){throw 'Media fingerprint mismatch'}
        }
        $row
      }
      $mediaReceipt|Set-Content -LiteralPath (Join-Path $base 'restore-media-receipt.txt') -Encoding utf8
      "Validated media files: $($mediaReceipt.Count)"
      "Media receipt SHA256: $((Get-FileHash -LiteralPath (Join-Path $base 'restore-media-receipt.txt') -Algorithm SHA256).Hash)"
    }
  }
} finally {

  & pg_ctl -D $data -m fast -w stop
}
} finally {
    foreach($key in $savedEnvironment.Keys){[Environment]::SetEnvironmentVariable($key,$savedEnvironment[$key])}
    if(Test-Path -LiteralPath (Join-Path $base 'pwfile')){[IO.File]::WriteAllText((Join-Path $base 'pwfile'),'')}
    if((Test-Path -LiteralPath (Join-Path $base 'pg/postmaster.pid')) -or
       (Test-Path -LiteralPath (Join-Path $base 'data/postmaster.pid'))){
        throw "Cluster may still be running, retained $base"
    }
    Move-SchoolTestToRecycleBin $root $base
}
