# =============================================================================
# Tests de l'enchaînement de sécurité de « lab attack » (hôte Windows).
# Vagrant et SSH sont remplacés par des fonctions définies DANS la portée du
# module (elles masquent les exécutables) : aucun hyperviseur n'est requis.
#   - le périmètre = les VMs RÉELLEMENT démarrées (vagrant status), pas la
#     dernière liste « lab up --only » ;
#   - isolement → instantané → preuve d'isolement → campagne ;
#   - preuve en échec ou aucune VM démarrée = aucune attaque ;
#   - une seule VM démarrée fonctionne (Windows PowerShell 5.1, StrictMode).
# Lancement : powershell -NoProfile -ExecutionPolicy Bypass -File scripts\host\test-attack.ps1
# =============================================================================
$ErrorActionPreference = 'Stop'
$script:failures = 0
function Assert-That([bool]$Condition, [string]$Message) {
    if ($Condition) { Write-Output "PASS  $Message" }
    else { Write-Output "FAIL  $Message"; $script:failures++ }
}

$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
# Dossier propre au test : le nettoyage final n'efface rien d'autre.
$work = 'D:\lab-store\tmp\test-attack'
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
$copy = Join-Path $work 'repo'
New-Item -ItemType Directory -Force (Join-Path $copy '.lab') | Out-Null
Set-Content -Path (Join-Path $copy '.lab\provider') -Value 'vmware_desktop' -Encoding ASCII
Set-Content -Path (Join-Path $copy '.lab\active-vms') -Value 'decoy' -Encoding ASCII

$module = Import-Module (Join-Path $repo 'scripts\host\Lab.psm1') -Force -PassThru
& $module {
    $script:testCalls = New-Object System.Collections.Generic.List[string]
    $script:testRunning = @()
    $script:testVerifyFails = $false
    function script:vagrant {
        $script:testCalls.Add('vagrant ' + ($args -join ' '))
        if ($args[0] -eq 'status') {
            foreach ($vm in 'kali', 'target', 'decoy', 'controller') {
                $state = if ($script:testRunning -contains $vm) { 'running' } else { 'poweroff' }
                "1700000000,$vm,state,$state"
            }
        }
        $global:LASTEXITCODE = 0
    }
    function script:ssh.exe {
        $command = ($args | Select-Object -Skip 8 | ForEach-Object { $_.Trim("'") }) -join ' '
        $script:testCalls.Add("lab-run $command")
        $global:LASTEXITCODE = if ($script:testVerifyFails -and $command -eq 'verify/isolation.yml') { 1 } else { 0 }
    }
}
function Invoke-Case([string[]]$Running, [bool]$VerifyFails = $false) {
    & $module { param($r, $v) $script:testCalls.Clear(); $script:testRunning = $r; $script:testVerifyFails = $v } $Running $VerifyFails
    $rc = Invoke-LabAttack -RepoRoot $copy -Arguments @('S1') 6>$null
    $calls = @(& $module { $script:testCalls } | Where-Object { $_ -notlike 'vagrant status*' })
    return @{ Rc = $rc; Calls = $calls }
}

# (a) Ordre et périmètre.
$case = Invoke-Case @('kali', 'target', 'controller')
$expected = @(
    'lab-run isolate.yml',
    'vagrant snapshot save --force kali pre-attack',
    'vagrant snapshot save --force target pre-attack',
    'vagrant snapshot save --force controller pre-attack',
    'lab-run verify/isolation.yml',
    'lab-run --attack S1'
)
Assert-That ($case.Rc -eq 0) 'attack réussit quand tout est vérifié'
Assert-That (($case.Calls -join ';') -eq ($expected -join ';')) 'isolement → instantané des VMs démarrées → preuve → campagne'
$active = (Get-Content (Join-Path $copy '.lab\active-vms') -Raw).Trim()
Assert-That ($active -eq 'kali,target,controller') 'périmètre = VMs réellement démarrées'
$marker = Get-Content (Join-Path $copy '.lab\snapshots\pre-attack.json') -Raw | ConvertFrom-Json
Assert-That ((@($marker.vms) -join ',') -eq 'kali,target,controller') 'marqueur : liste des VMs'

# (b) Une seule VM démarrée (tableau d'un élément sous StrictMode).
$case = Invoke-Case @('controller')
Assert-That ($case.Rc -eq 0) 'attack fonctionne avec une seule VM démarrée'

# (c) Preuve en échec : pas de campagne.
$case = Invoke-Case @('kali', 'controller') $true
Assert-That ($case.Rc -ne 0) 'attack échoue si la preuve échoue'
Assert-That (-not ($case.Calls -contains 'lab-run --attack S1')) 'aucune campagne sans preuve'

# (d) Aucune VM démarrée : refus avant tout appel au contrôleur.
$case = Invoke-Case @()
Assert-That ($case.Rc -ne 0) 'attack refuse sans VM démarrée'
Assert-That (@($case.Calls | Where-Object { $_ -like 'lab-run*' }).Count -eq 0) 'aucun appel au contrôleur sans VM démarrée'

Remove-Item $work -Recurse -Force
if ($script:failures) { Write-Output "$($script:failures) test(s) en échec"; exit 1 }
Write-Output 'Tous les tests de lab attack passent.'
