# Only launch isolated synthetic services from this independent checkout.
param([Parameter(Mandatory=$true)][string]$Jar,[Parameter(Mandatory=$true)][string]$Chromium,[Parameter(Mandatory=$true)][string]$FFmpeg,[Parameter(Mandatory=$true)][string]$FFprobe)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$independentMarker=Join-Path $root 'docs/engineering-plan.md'
if((Split-Path -Leaf $root) -notin @('Vocational-school-independent','Vocational-school') -or !(Test-Path -LiteralPath $independentMarker -PathType Leaf) -or (Get-Content -LiteralPath $independentMarker -Raw) -notmatch '(?m)^Product input: independent product requirements SHA256 3916083D2ADA0AE26B184E3D3A7C327F71CBCDED868D22441B7F7CE394B8A2DB\.' ){throw 'Not the independent checkout'}
$resolved=(Resolve-Path -LiteralPath $Jar).Path
$binary=(Resolve-Path -LiteralPath $Chromium).Path
$mediaTool=(Resolve-Path -LiteralPath $FFmpeg).Path
$mediaProbe=(Resolve-Path -LiteralPath $FFprobe).Path
foreach($exe in @($mediaTool,$mediaProbe)){if(!$exe.StartsWith(($root+'\.local\tools\'),[StringComparison]::OrdinalIgnoreCase)){throw 'Media executable must be separately verified in isolated tools directory'}}
if(!$binary.StartsWith(($root+'\.local\pw-browsers\'),[StringComparison]::OrdinalIgnoreCase)){throw 'Browser must be the verified isolated executable'}
if(!$resolved.StartsWith(($root+'\target\'),[StringComparison]::OrdinalIgnoreCase)){throw 'JAR must be from the independent target directory'}
foreach($port in @(19583,18173,18174)){if(Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue){throw "Port $port occupied; no services changed"}}
$base=Join-Path $root ('.local/browser-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $base | Out-Null
$password=[Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$pwfile=Join-Path $base 'pwfile';[IO.File]::WriteAllText($pwfile,$password)
$data=Join-Path $base 'pg'
& initdb -D $data -U voc_test --auth=scram-sha-256 --pwfile=$pwfile --encoding=UTF8 --locale=C
if($LASTEXITCODE -ne 0){throw 'initdb failed'}
Remove-Item -LiteralPath $pwfile
& pg_ctl -D $data -l (Join-Path $base 'pg.log') -o "-p 19583 -h 127.0.0.1 -c shared_buffers=48MB -c max_connections=30" -w start
if($LASTEXITCODE -ne 0){throw 'New database start failed'}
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
 $env:VOC_CHROMIUM_PATH=$binary;$env:VOC_E2E_ISOLATED='true';$env:PLAYWRIGHT_BROWSERS_PATH=Join-Path $root '.local/pw-browsers'
 $backend=Start-Process java -ArgumentList @('-Xmx384m','-jar',$resolved,'--server.address=127.0.0.1') -WorkingDirectory $root -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $base 'server.out') -RedirectStandardError (Join-Path $base 'server.err')
 $front=Start-Process node -ArgumentList @('--max-old-space-size=512','node_modules/vite/bin/vite.js','--host','127.0.0.1') -WorkingDirectory (Join-Path $root 'web') -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $base 'web.out') -RedirectStandardError (Join-Path $base 'web.err')
 $ready=$false
 for($i=0;$i -lt 40;$i++){if($backend.HasExited -or $front.HasExited){throw 'Independent web process exited'};try{if((Invoke-WebRequest 'http://127.0.0.1:18174/api/catalog' -TimeoutSec 2).StatusCode -eq 200){$ready=$true;break}}catch{};Start-Sleep -Seconds 1}
 if(!$ready){throw 'Independent services failed readiness'}
 Push-Location (Join-Path $root 'web')
 try{npm.cmd run test:e2e; $testResult=$LASTEXITCODE}finally{Pop-Location}
 if($testResult -ne 0){throw "Browser test failed: $testResult"}
}finally{
 if($front -and !$front.HasExited){Stop-Process -Id $front.Id -ErrorAction SilentlyContinue}
 if($backend -and !$backend.HasExited){Stop-Process -Id $backend.Id -ErrorAction SilentlyContinue}
 & pg_ctl -D $data -m fast -w stop
 Remove-Item Env:PGPASSWORD,Env:DATABASE_URL,Env:DATABASE_USER,Env:DATABASE_PASSWORD,Env:BOOTSTRAP_ADMIN_USERNAME,Env:BOOTSTRAP_ADMIN_PASSWORD,Env:VOC_E2E_ADMIN_USERNAME,Env:VOC_E2E_ADMIN_PASSWORD,Env:VOC_E2E_ISOLATED,Env:MEDIA_ROOT,Env:COOKIE_SECURE,Env:PLAYWRIGHT_BROWSERS_PATH,Env:VOC_CHROMIUM_PATH,Env:VOC_E2E_MEDIA_FIXTURE,Env:FFMPEG_PATH,Env:FFPROBE_PATH -ErrorAction SilentlyContinue
}
