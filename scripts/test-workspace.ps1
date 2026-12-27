# These scripts own only a fresh synthetic cluster and its temporary files.
function Assert-SchoolProject {
    param([string]$Root)
    $project=([xml](Get-Content -LiteralPath (Join-Path $Root 'pom.xml') -Raw)).project
    if($project.groupId -ne 'dev.vocschool' -or $project.artifactId -ne 'vocschool'){
        throw 'Expected the Vocational-school Maven project'
    }
}

function Move-SchoolTestToRecycleBin {
    param([string]$Root,[string]$Path)
    $item=Get-Item -LiteralPath $Path -Force
    if($item.Parent.FullName -ne (Join-Path $Root '.local') -or $item.Name -notmatch '^(browser|pg|trivy)-[0-9a-f]{32}$' -or
       $item.LinkType -or $item.Parent.LinkType -or (Get-ChildItem -Force -LiteralPath $Path -Attributes ReparsePoint -Recurse)){
        throw 'Unexpected test directory, retained for inspection'
    }
    [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteDirectory($item.FullName,'OnlyErrorDialogs','SendToRecycleBin')
    if(Test-Path -LiteralPath $Path){throw 'Temporary directory still present'}
}

function Start-SchoolTestCluster {
    param([string]$Data,[int]$Port)
    # pg_ctl can pass the PowerShell pipeline to the background server on Windows.
    $log=Join-Path (Split-Path $Data) 'postgres.log'
    $pg=Start-Process pg_ctl -WindowStyle Hidden -PassThru -ArgumentList @(
        '-D',('"{0}"' -f $Data),'-l',('"{0}"' -f $log),'-o',
        ('"-p {0} -h 127.0.0.1 -c shared_buffers=48MB -c max_connections=30"' -f $Port),'-w','start')
    $pg.WaitForExit()
    if($pg.ExitCode -ne 0){throw "Synthetic cluster failed to start. See $log"}
}
