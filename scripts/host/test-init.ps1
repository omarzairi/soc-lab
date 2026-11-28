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
# Tout ce que crée le test vit sous SON propre dossier : le nettoyage final
# ne doit jamais effacer d'autres fichiers de D:\lab-store\tmp.
$work = 'D:\lab-store\tmp\test-init'
if (Test-Path $work) { Remove-Item $work -Recurse -Force }
$copy = Join-Path $work 'repo'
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
# (d bis) Les secrets (mots de passe, jetons, clé de l'AC, écrits par le
#     contrôleur dans .lab\secrets) n'héritent pas des droits du dossier du
#     dépôt : réservés à l'utilisateur courant et à SYSTEM.
$secrets = Join-Path $copy '.lab\secrets'
$secretsAcl = if (Test-Path $secrets) { Get-Acl $secrets } else { $null }
Assert-That ($null -ne $secretsAcl -and $secretsAcl.AreAccessRulesProtected) 'les secrets n''héritent pas des droits du dépôt'
$secretOthers = if ($secretsAcl) { @($secretsAcl.Access | Where-Object { $_.AccessControlType -eq 'Allow' -and $_.IdentityReference -notmatch [regex]::Escape($env:USERNAME) -and $_.IdentityReference -notmatch 'SYSTEM' }) } else { @('absent') }
Assert-That ($secretOthers.Count -eq 0) 'les secrets sont réservés à l''utilisateur'

# (e) « up » refuse de démarrer si le magasin d'artefacts est incomplet,
#     avec un message clair, sans appeler Vagrant.
$env:LAB_STORE = Join-Path $work 'empty-store'
New-Item -ItemType Directory -Force $env:LAB_STORE | Out-Null
$output = (& $lab up --only controller 2>&1 | Out-String)
Assert-That ($LASTEXITCODE -ne 0) 'up échoue si le magasin est incomplet'
Assert-That ($output -match "magasin d'artefacts incomplet") 'up explique pourquoi (magasin incomplet)'
Assert-That (-not (Test-Path (Join-Path $copy '.vagrant'))) 'up n''a pas appelé Vagrant'
Remove-Item Env:\LAB_STORE

# (f) « up --only » ne vérifie QUE les images utiles aux VMs demandées, pour
#     l'hyperviseur courant : une image Kali encore en téléchargement ne doit
#     pas empêcher de démarrer le contrôleur (Ubuntu).
$fakeStore = Join-Path $work 'partial-store'
$ubuntuBox = Join-Path $fakeStore 'boxes\u.box'
New-Item -ItemType Directory -Force (Split-Path $ubuntuBox) | Out-Null
[IO.File]::WriteAllBytes($ubuntuBox, [byte[]](1..64))
$ubuntuHash = (Get-FileHash $ubuntuBox -Algorithm SHA256).Hash.ToLower()
$partialTsv = Join-Path $fakeStore 'artifacts.tsv'
[IO.File]::WriteAllLines($partialTsv, @(
    "key`tkind`tname`tversion`tprovider`trelpath`talgo`tchecksum`turl",
    "ubuntu-vmware`tbox`tlab/ubuntu-24.04`t1`tvmware_desktop`tboxes/u.box`tsha256`t$ubuntuHash`thttps://example.invalid/u",
    "kali-vmware`tbox`tlab/kali-rolling`t1`tvmware_desktop`tboxes/k.box`tsha256`t00`thttps://example.invalid/k",
    "ubuntu-virtualbox`tbox`tlab/ubuntu-24.04`t1`tvirtualbox`tboxes/uv.box`tsha256`t00`thttps://example.invalid/uv",
    "splunk-enterprise`tpackage`tsplunk`t1`t-`tpackages/s.deb`tsha512`t00`thttps://example.invalid/s"
))
$env:LAB_STORE = $fakeStore
# La garde franchie, « up » appelle Vagrant, qui échoue ici (la copie n'a pas
# de Vagrantfile) en écrivant sur stderr : sous PowerShell 5.1, c'est fatal
# avec ErrorActionPreference=Stop. On tolère donc stderr pour ces deux appels.
$ErrorActionPreference = 'Continue'
$output = (& $lab up --only controller --artifacts $partialTsv 2>&1 | Out-String)
Assert-That ($output -notmatch "magasin d'artefacts incomplet") 'up --only controller ignore Kali, VirtualBox et les paquets'
$output = (& $lab up --only kali --artifacts $partialTsv 2>&1 | Out-String)
Assert-That ($output -match "magasin d'artefacts incomplet") 'up --only kali exige l''image Kali'
$ErrorActionPreference = 'Stop'
Remove-Item Env:\LAB_STORE

Remove-Item $work -Recurse -Force
if ($script:failures -gt 0) { Write-Output "$script:failures test(s) en échec"; exit 1 }
Write-Output 'Tous les tests passent'
exit 0
