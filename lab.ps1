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
Import-Module (Join-Path $RepoRoot 'scripts\host\Lab.psm1') -Force
Set-LabDefaultEnvironment

function Show-Usage {
    Write-Host @'
Utilisation : lab <commande> [options]

Préparation :
  init [--allow-c]       vérifie l'hôte, crée la clé SSH du laboratoire
  store fetch            télécharge les artefacts manquants et les vérifie
  store verify           vérifie la présence et l'intégrité de chaque artefact
  store export <dossier> copie le magasin vers un dossier (clé USB, partage)
  store import <dossier> importe un magasin copié depuis un autre PC

Machines virtuelles :
  up [--profile lite|standard|full] [--only vm1,vm2]
                         crée/démarre les VMs (le contrôleur en dernier)
  halt | status | destroy
  ssh <vm>               shell sur une VM (tant que le NAT est actif)
  snapshot <nom>         instantané de toutes les VMs
  restore <nom>          restaure un instantané

Ansible (exécuté sur le contrôleur) :
  run <playbook> [options ansible-playbook]
  run --adhoc <motif> <commande>
  test                   lint + tests unitaires sur le contrôleur

Options : --artifacts <fichier.tsv>  (par défaut config\artifacts.tsv)
'@
}

# Analyse des options communes ; le reste est positionnel.
$ArtifactsPath = Join-Path $RepoRoot 'config\artifacts.tsv'
$SizeProfile = $null
$Only = @()
$AllowC = $false
$positional = New-Object System.Collections.Generic.List[string]
if ($Rest) {
    for ($i = 0; $i -lt $Rest.Count; $i++) {
        switch ($Rest[$i]) {
            '--artifacts' { $ArtifactsPath = $Rest[$i + 1]; $i++ }
            '--profile' { $SizeProfile = $Rest[$i + 1]; $i++ }
            '--only' { $Only = $Rest[$i + 1] -split ','; $i++ }
            '--allow-c' { $AllowC = $true }
            default { $positional.Add($Rest[$i]) }
        }
    }
}
$first = if ($positional.Count -gt 0) { $positional[0] } else { '' }

switch ($Command) {
    'init' {
        if (-not (Invoke-LabInit -RepoRoot $RepoRoot -AllowC:$AllowC)) { exit 1 }
        Write-Host 'Laboratoire initialisé. Étape suivante : lab store fetch, puis lab up.'
    }
    'store' {
        $store = Get-LabStoreRoot
        switch ($first) {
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
    'up' { exit (Invoke-LabUp -RepoRoot $RepoRoot -SizeProfile $SizeProfile -Only $Only -ArtifactsPath $ArtifactsPath) }
    'halt' { exit (Invoke-LabVagrant -RepoRoot $RepoRoot -Arguments @('halt')) }
    'status' { exit (Invoke-LabVagrant -RepoRoot $RepoRoot -Arguments @('status')) }
    'destroy' { exit (Invoke-LabVagrant -RepoRoot $RepoRoot -Arguments @('destroy', '--force')) }
    'ssh' {
        if (-not $first) { Show-Usage; exit 2 }
        exit (Invoke-LabVagrant -RepoRoot $RepoRoot -Arguments (@('ssh') + $positional.ToArray()))
    }
    'snapshot' {
        if (-not $first) { Show-Usage; exit 2 }
        exit (Invoke-LabVagrant -RepoRoot $RepoRoot -Arguments @('snapshot', 'save', $first))
    }
    'restore' {
        if (-not $first) { Show-Usage; exit 2 }
        exit (Invoke-LabVagrant -RepoRoot $RepoRoot -Arguments @('snapshot', 'restore', $first, '--no-provision'))
    }
    'run' {
        if (-not $first) { Show-Usage; exit 2 }
        exit (Invoke-LabRemote -RepoRoot $RepoRoot -Arguments $positional.ToArray())
    }
    'test' { exit (Invoke-LabRemote -RepoRoot $RepoRoot -Arguments @('--test')) }
    default { Show-Usage; if ($Command) { exit 2 } }
}
exit 0
