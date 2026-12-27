# Only launch isolated synthetic services from this independent checkout.
param([Parameter(Mandatory=$true)][string]$Jar,[Parameter(Mandatory=$true)][string]$Chromium,[Parameter(Mandatory=$true)][string]$FFmpeg,[Parameter(Mandatory=$true)][string]$FFprobe)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'test-workspace.ps1')
Assert-SchoolProject $root
$resolved=(Resolve-Path -LiteralPath $Jar).Path
$binary=(Resolve-Path -LiteralPath $Chromium).Path
$mediaTool=(Resolve-Path -LiteralPath $FFmpeg).Path
$mediaProbe=(Resolve-Path -LiteralPath $FFprobe).Path
foreach($exe in @($mediaTool,$mediaProbe)){if(!$exe.StartsWith(($root+'\.local\tools\'),[StringComparison]::OrdinalIgnoreCase)){throw 'Media executable must be separately verified in isolated tools directory'}}
if(!$binary.StartsWith(($root+'\.local\pw-browsers\'),[StringComparison]::OrdinalIgnoreCase)){throw 'Browser must be the verified isolated executable'}
if($resolved -ne (Join-Path $root 'target/vocschool.jar')){throw 'JAR must be from the independent target directory'}
foreach($port in @(19583,18173,18174)){if(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue){throw "Port $port occupied; no services changed"}}
$base=Join-Path $root ('.local/browser-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base | Out-Null
$savedEnvironment=@{}
foreach($name in @('BOOTSTRAP_ADMIN_PASSWORD','BOOTSTRAP_ADMIN_USERNAME','COOKIE_SECURE','DATABASE_PASSWORD','DATABASE_URL','DATABASE_USER','FFMPEG_PATH','FFPROBE_PATH','MEDIA_ROOT','PGPASSWORD','PLAYWRIGHT_BROWSERS_PATH','VOC_CHROMIUM_PATH','VOC_E2E_ADMIN_PASSWORD','VOC_E2E_ADMIN_USERNAME','VOC_E2E_ISOLATED','VOC_E2E_MEDIA_FIXTURE','VOC_E2E_PORT')){$savedEnvironment[$name]=[Environment]::GetEnvironmentVariable($name)}
try {
$password=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$pwfile=Join-Path $base 'pwfile';[IO.File]::WriteAllText($pwfile,$password)
$data=Join-Path $base 'pg'
& initdb -D $data -U voc_test --auth=scram-sha-256 --pwfile=$pwfile --encoding=UTF8 --locale=C
if($LASTEXITCODE -ne 0){throw 'initdb failed'}
[IO.File]::WriteAllText($pwfile,'')
Start-SchoolTestCluster $data 19583
$backend=$null;$front=$null
try{
 $env:PGPASSWORD=$password
 & createdb -h 127.0.0.1 -p 19583 -U voc_test voc_test
 if($LASTEXITCODE -ne 0){throw 'createdb failed'}
 $env:DATABASE_URL='jdbc:postgresql://127.0.0.1:19583/voc_test';$env:DATABASE_USER='voc_test';$env:DATABASE_PASSWORD=$password
 $env:COOKIE_SECURE='false';$env:MEDIA_ROOT=Join-Path $base 'media'
 $env:FFMPEG_PATH=$mediaTool;$env:FFPROBE_PATH=$mediaProbe
 $fixture=Join-Path $base 'original-silent-fixture.mp4'
 & $mediaTool -nostdin -v error -f lavfi -i 'color=c=green:s=320x240:r=10:d=28' -an -c:v libx264 -threads 1 -pix_fmt yuv420p $fixture
 if($LASTEXITCODE -ne 0){throw 'Could not generate synthetic silent visual fixture'}
 $env:VOC_E2E_MEDIA_FIXTURE=$fixture
 $env:BOOTSTRAP_ADMIN_USERNAME='synthetic-admin'
 $env:BOOTSTRAP_ADMIN_PASSWORD=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24))
 $env:VOC_E2E_ADMIN_USERNAME=$env:BOOTSTRAP_ADMIN_USERNAME;$env:VOC_E2E_ADMIN_PASSWORD=$env:BOOTSTRAP_ADMIN_PASSWORD
 $env:VOC_E2E_PORT='18174';$env:VOC_CHROMIUM_PATH=$binary;$env:VOC_E2E_ISOLATED='true';$env:PLAYWRIGHT_BROWSERS_PATH=Join-Path $root '.local/pw-browsers'
 $backend=Start-Process java -ArgumentList @('-Xmx384m','-jar',$resolved,'--server.address=127.0.0.1') -WorkingDirectory $root -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $base 'server.out') -RedirectStandardError (Join-Path $base 'server.err')
 $front=Start-Process node -ArgumentList @('--max-old-space-size=512','node_modules/vite/bin/vite.js','--host','127.0.0.1') -WorkingDirectory (Join-Path $root 'web') -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $base 'web.out') -RedirectStandardError (Join-Path $base 'web.err')
 $ready=$false
 for($i=0;$i -lt 40;$i++){if($backend.HasExited -or $front.HasExited){throw 'Independent web process exited'};try{if((Invoke-WebRequest 'http://127.0.0.1:18174/api/catalog' -TimeoutSec 2).StatusCode -eq 200){$ready=$true;break}}catch{};Start-Sleep -Seconds 1}
 if(!$ready){throw 'Independent services failed readiness'}
 Push-Location (Join-Path $root 'web')
 try{
   $report=Join-Path $base 'browser.json'
   & node node_modules/playwright/cli.js test --output (Join-Path $base 'playwright') --reporter=json > $report
   $testResult=$LASTEXITCODE
   if($testResult -eq 0){
     & python (Join-Path $PSScriptRoot 'verify_results.py') browser $report
     $testResult=$LASTEXITCODE
   }else{
     $failed=(Get-Content -LiteralPath $report -Raw|ConvertFrom-Json).suites.specs.tests.results
     foreach($item in $failed){if($item.error){Write-Warning $item.error.message}}
   }
 }finally{Pop-Location}
 if($testResult -ne 0){throw "Browser test failed: $testResult"}
}finally{
 if($front -and !$front.HasExited){Stop-Process -Id $front.Id -ErrorAction SilentlyContinue}
 if($backend -and !$backend.HasExited){Stop-Process -Id $backend.Id -ErrorAction SilentlyContinue}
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
