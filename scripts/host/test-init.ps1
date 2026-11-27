# =============================================================================
# Tests de « lab init » et de la garde de « lab up » (hôte Windows).
# Lancement : powershell -NoProfile -ExecutionPolicy Bypass -File scripts\host\test-init.ps1
# Prérequis : l'hôte de test a Vagrant + l'utilitaire VMware installés.
# =============================================================================
$ErrorActionPreference = 'Stop'
$script:failures = 0
function Assert-That([bool]$Condition, [string]$Message) {
    if ($Condition) { Write-Output "PASS  $Message" }
    else { Write-Output "FAIL  $Message"; $script:failures++ }
}

$repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)

# Copie minimale du dépôt dans un dossier temporaire sur D: (le .lab\ créé
# par le test ne doit pas toucher l'état réel du laboratoire).
$copy = 'D:\lab-store\tmp\lab-init-test'
if (Test-Path $copy) { Remove-Item $copy -Recurse -Force }
New-Item -ItemType Directory -Force $copy | Out-Null
Copy-Item (Join-Path $repo 'lab.ps1'), (Join-Path $repo 'lab.cmd') $copy
Copy-Item (Join-Path $repo 'scripts') $copy -Recurse
Copy-Item (Join-Path $repo 'config') $copy -Recurse
$lab = Join-Path $copy 'lab.cmd'
$key = Join-Path $copy '.lab\ssh\id_ed25519'

# (a) Premier « init » : réussit et crée la clé SSH du laboratoire.
& $lab init | Out-Null
Assert-That ($LASTEXITCODE -eq 0) 'init réussit sur un hôte conforme'
Assert-That (Test-Path $key) 'init crée la clé SSH du laboratoire'
$firstHash = if (Test-Path $key) { (Get-FileHash $key).Hash } else { '' }

# (b) Second « init » : la clé N'EST PAS régénérée (sinon Ansible perdrait
#     l'accès à toutes les VMs déjà créées).
& $lab init | Out-Null
Assert-That ($LASTEXITCODE -eq 0) 'init est rejouable'
$secondHash = if (Test-Path $key) { (Get-FileHash $key).Hash } else { 'absent' }
Assert-That ($firstHash -eq $secondHash) 'la clé SSH est conservée au second init'

# (c) Le fournisseur détecté est VMware quand son utilitaire est installé.
$providerFile = Join-Path $copy '.lab\provider'
if (Get-Service VagrantVMware -ErrorAction SilentlyContinue) {
    $provider = if (Test-Path $providerFile) { (Get-Content $providerFile -Raw).Trim() } else { '' }
    Assert-That ($provider -eq 'vmware_desktop') 'fournisseur détecté : vmware_desktop'
}

# (d) La clé privée n'est lisible que par l'utilisateur courant (sinon
#     OpenSSH refuse de l'utiliser : « UNPROTECTED PRIVATE KEY FILE »).
$acl = (Get-Acl $key).Access | Where-Object { $_.AccessControlType -eq 'Allow' }
$others = @($acl | Where-Object { $_.IdentityReference -notmatch [regex]::Escape($env:USERNAME) -and $_.IdentityReference -notmatch 'SYSTEM|Administrat' })
Assert-That ($others.Count -eq 0) 'la clé privée est réservée à l''utilisateur'

# (e) « up » refuse de démarrer si le magasin d'artefacts est incomplet,
#     avec un message clair, sans appeler Vagrant.
$env:LAB_STORE = 'D:\lab-store\tmp\empty-store'
New-Item -ItemType Directory -Force $env:LAB_STORE | Out-Null
$output = (& $lab up --only controller 2>&1 | Out-String)
Assert-That ($LASTEXITCODE -ne 0) 'up échoue si le magasin est incomplet'
Assert-That ($output -match "magasin d'artefacts incomplet") 'up explique pourquoi (magasin incomplet)'
Assert-That (-not (Test-Path (Join-Path $copy '.vagrant'))) 'up n''a pas appelé Vagrant'
Remove-Item Env:\LAB_STORE

Remove-Item $copy -Recurse -Force
Remove-Item 'D:\lab-store\tmp' -Recurse -Force -ErrorAction SilentlyContinue
if ($script:failures -gt 0) { Write-Output "$script:failures test(s) en échec"; exit 1 }
Write-Output 'Tous les tests passent'
exit 0
