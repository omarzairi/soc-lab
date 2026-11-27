# =============================================================================
# Tests du module Store.psm1 (magasin d'artefacts), sans dépendance externe.
# Lancement : powershell -NoProfile -ExecutionPolicy Bypass -File scripts\host\test-store.ps1
# Code de sortie : 0 si tous les tests passent, 1 sinon.
# =============================================================================
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'Store.psm1') -Force

$script:failures = 0
function Assert-That([bool]$Condition, [string]$Message) {
    if ($Condition) { Write-Output "PASS  $Message" }
    else { Write-Output "FAIL  $Message"; $script:failures++ }
}

# Magasin temporaire dont le chemin CONTIENT UN ESPACE (cas d'un PC où le
# magasin serait par exemple dans « E:\Lab Store »).
$root = Join-Path ([IO.Path]::GetTempPath()) 'lab store test'
if (Test-Path $root) { Remove-Item $root -Recurse -Force }
$boxDir = Join-Path $root 'boxes\fake\1.0.0'
New-Item -ItemType Directory -Force $boxDir | Out-Null
$box = Join-Path $boxDir 'vmware_desktop-amd64.box'
[IO.File]::WriteAllBytes($box, [byte[]](0..1023 | ForEach-Object { $_ % 256 }))
$hash = (Get-FileHash $box -Algorithm SHA256).Hash.ToLower()

# Liste d'artefacts minimale au format de config/artifacts.tsv.
$tsv = Join-Path $root 'artifacts.tsv'
$lines = @(
    '# commentaire : doit être ignoré',
    "key`tkind`tname`tversion`tprovider`trelpath`talgo`tchecksum`turl",
    "fake-vmware`tbox`tlab/fake`t1.0.0`tvmware_desktop`tboxes/fake/1.0.0/vmware_desktop-amd64.box`tsha256`t$hash`thttps://example.invalid/fake.box"
)
[IO.File]::WriteAllLines($tsv, $lines)

# (a) Un artefact intact est accepté.
$result = Invoke-LabStoreVerify -StoreRoot $root -ArtifactsPath $tsv
Assert-That $result.Ok 'verify accepte un artefact intact'

# (b) Un artefact tronqué (téléchargement interrompu) est signalé.
$bytes = [IO.File]::ReadAllBytes($box)
[IO.File]::WriteAllBytes($box, $bytes[0..511])
$result = Invoke-LabStoreVerify -StoreRoot $root -ArtifactsPath $tsv
Assert-That (-not $result.Ok) 'verify refuse un artefact tronqué'
Assert-That ($result.Bad -contains 'fake-vmware') 'verify nomme l''artefact tronqué'
[IO.File]::WriteAllBytes($box, $bytes)

# (c) Le catalogue Vagrant contient une URL file:/// correctement encodée.
Write-LabBoxCatalog -StoreRoot $root -ArtifactsPath $tsv
$catalogPath = Join-Path $root 'catalog\lab-fake.json'
Assert-That (Test-Path $catalogPath) 'catalogue écrit sous catalog\lab-fake.json'
$catalog = Get-Content $catalogPath -Raw | ConvertFrom-Json
$provider = $catalog.versions[0].providers[0]
$url = $provider.url
Assert-That ($catalog.name -eq 'lab/fake') 'nom de la boîte dans le catalogue'
Assert-That ($provider.checksum -eq $hash -and $provider.checksum_type -eq 'sha256') 'somme de contrôle dans le catalogue'
Assert-That ($url.StartsWith('file:///') -and $url.Contains('%20') -and -not $url.Contains('\')) 'URL file:/// encodée (%20, barres obliques)'

# (d) L'URL se reconvertit exactement vers le vrai chemin du fichier.
Assert-That ([Uri]::new($url).LocalPath -eq $box) 'URL -> chemin local identique'

# (f) Un artefact verrouillé par un autre processus (téléchargement en cours)
#     est signalé comme non vérifiable, sans faire planter la vérification.
$lock = [IO.File]::Open($box, 'Open', 'ReadWrite', 'None')
try {
    $result = $null
    try { $result = Invoke-LabStoreVerify -StoreRoot $root -ArtifactsPath $tsv } catch { $result = $null }
    Assert-That ($null -ne $result) 'verify ne plante pas sur un fichier verrouillé'
    Assert-That (($null -ne $result) -and (-not $result.Ok) -and ($result.Bad -contains 'fake-vmware')) 'verify signale le fichier verrouillé comme non valide'
} finally { $lock.Close() }

# (e) Un artefact absent est signalé comme manquant.
Remove-Item $box
$result = Invoke-LabStoreVerify -StoreRoot $root -ArtifactsPath $tsv
Assert-That ((-not $result.Ok) -and ($result.Missing -contains 'fake-vmware')) 'verify signale un artefact manquant'

Remove-Item $root -Recurse -Force
if ($script:failures -gt 0) { Write-Output "$script:failures test(s) en échec"; exit 1 }
Write-Output 'Tous les tests passent'
exit 0
