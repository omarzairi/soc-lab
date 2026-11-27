# =============================================================================
# lab.ps1 : interface en ligne de commande du laboratoire (hôte Windows)
# =============================================================================
# Utilisation : .\lab.cmd <commande> [options]   (lab.cmd contourne la
# politique d'exécution PowerShell sans la modifier sur le poste).
# Sous Linux, utiliser ./lab.sh, qui offre les mêmes commandes.
# =============================================================================
[CmdletBinding()]
param(
    [Parameter(Position = 0)][string]$Command,
    [Parameter(Position = 1, ValueFromRemainingArguments = $true)][string[]]$Rest
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$RepoRoot = $PSScriptRoot
Import-Module (Join-Path $RepoRoot 'scripts\host\Store.psm1') -Force

function Show-Usage {
    Write-Host @'
Utilisation : lab <commande> [options]

Magasin d'artefacts (images Vagrant, paquets Splunk) :
  store fetch            télécharge les artefacts manquants et les vérifie
  store verify           vérifie la présence et l'intégrité de chaque artefact
  store export <dossier> copie le magasin vers un dossier (clé USB, partage)
  store import <dossier> importe un magasin copié depuis un autre PC

Option commune : --artifacts <fichier.tsv>  (par défaut config\artifacts.tsv)
'@
}

# Extrait « --artifacts <chemin> » des arguments restants, s'il est présent.
$ArtifactsPath = Join-Path $RepoRoot 'config\artifacts.tsv'
$positional = New-Object System.Collections.Generic.List[string]
if ($Rest) {
    for ($i = 0; $i -lt $Rest.Count; $i++) {
        if ($Rest[$i] -eq '--artifacts') { $ArtifactsPath = $Rest[$i + 1]; $i++ }
        else { $positional.Add($Rest[$i]) }
    }
}

switch ($Command) {
    'store' {
        $store = Get-LabStoreRoot
        $sub = if ($positional.Count -gt 0) { $positional[0] } else { '' }
        switch ($sub) {
            'fetch' {
                Write-Host "Magasin : $store"
                $result = Invoke-LabStoreFetch -StoreRoot $store -ArtifactsPath $ArtifactsPath
                if (-not $result.Ok) { exit 1 }
            }
            'verify' {
                Write-Host "Magasin : $store"
                $result = Invoke-LabStoreVerify -StoreRoot $store -ArtifactsPath $ArtifactsPath
                if (-not $result.Ok) { Write-Host "Magasin incomplet : lancez « lab store fetch »."; exit 1 }
                Write-Host 'Magasin complet et intact.'
            }
            'export' {
                if ($positional.Count -lt 2) { Show-Usage; exit 2 }
                $result = Export-LabStore -StoreRoot $store -Destination $positional[1] -ArtifactsPath $ArtifactsPath
                if (-not $result.Ok) { exit 1 }
            }
            'import' {
                if ($positional.Count -lt 2) { Show-Usage; exit 2 }
                $result = Import-LabStore -Source $positional[1] -StoreRoot $store -ArtifactsPath $ArtifactsPath
                if (-not $result.Ok) { exit 1 }
            }
            default { Show-Usage; exit 2 }
        }
    }
    default { Show-Usage; if ($Command) { exit 2 } }
}
exit 0
