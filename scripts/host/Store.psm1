# =============================================================================
# Store.psm1 : magasin d'artefacts du laboratoire (hôte Windows)
# =============================================================================
# Le magasin contient les fichiers volumineux dont la construction dépend :
# images Vagrant (.box) et paquets Splunk (.deb). Chacun est épinglé dans
# config/artifacts.tsv avec sa somme de contrôle.
#
# Pourquoi un magasin local ? Le registre public HCP Vagrant ferme le
# 2026-12-31 : après cette date, les images ne seront plus téléchargeables.
# Le magasin se copie d'un PC à l'autre (Export-LabStore / Import-LabStore).
# =============================================================================
Set-StrictMode -Version Latest

function Get-LabStoreRoot {
    <# Racine du magasin : $env:LAB_STORE, sinon D:\lab-store (jamais C:). #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    if ($env:LAB_STORE) { return $env:LAB_STORE }
    return 'D:\lab-store'
}

function Read-LabArtifact {
    <# Lit artifacts.tsv : ignore les lignes vides et les commentaires (#). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $lines = Get-Content -LiteralPath $Path -Encoding UTF8 |
        Where-Object { $_.Trim() -and -not $_.TrimStart().StartsWith('#') }
    # La première ligne restante est l'en-tête (key, kind, name…).
    return @($lines | ConvertFrom-Csv -Delimiter "`t")
}

function Get-LabArtifactPath {
    <# Chemin absolu d'un artefact dans le magasin (relpath utilise des « / »). #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$StoreRoot, [Parameter(Mandatory)]$Artifact)
    return [IO.Path]::GetFullPath((Join-Path $StoreRoot ($Artifact.relpath -replace '/', '\')))
}

function Get-LabArtifactStatus {
    <# Renvoie 'ok', 'bad' (somme de contrôle différente) ou 'missing'. #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][ValidateSet('sha256', 'sha512')][string]$Algorithm,
        [Parameter(Mandatory)][string]$Expected
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return 'missing' }
    try {
        $actual = (Get-FileHash -LiteralPath $Path -Algorithm $Algorithm.ToUpper() -ErrorAction Stop).Hash.ToLower()
    } catch {
        # Fichier illisible (souvent : téléchargement encore en cours dans un
        # autre processus). Il ne peut pas être déclaré intact.
        return 'bad'
    }
    if ($actual -eq $Expected.ToLower()) { return 'ok' }
    return 'bad'
}

function Invoke-LabStoreVerify {
    <#
    Vérifie chaque artefact épinglé. Renvoie un objet { Ok; Bad; Missing }.
    Ok n'est vrai que si TOUS les artefacts sont présents et intacts.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$StoreRoot, [Parameter(Mandatory)][string]$ArtifactsPath,
          # Facultatif : ne vérifier que ces artefacts (ex. les images utiles à « up --only »).
          [string[]]$Keys)
    $bad = New-Object System.Collections.Generic.List[string]
    $missing = New-Object System.Collections.Generic.List[string]
    foreach ($artifact in Read-LabArtifact -Path $ArtifactsPath) {
        if ($PSBoundParameters.ContainsKey('Keys') -and ($Keys -notcontains $artifact.key)) { continue }
        $path = Get-LabArtifactPath -StoreRoot $StoreRoot -Artifact $artifact
        $status = Get-LabArtifactStatus -Path $path -Algorithm $artifact.algo -Expected $artifact.checksum
        switch ($status) {
            'ok' { Write-Host ("  OK        {0}" -f $artifact.key) }
            'bad' { Write-Host ("  CORROMPU  {0}  ({1})" -f $artifact.key, $path); $bad.Add($artifact.key) }
            'missing' { Write-Host ("  MANQUANT  {0}" -f $artifact.key); $missing.Add($artifact.key) }
        }
    }
    return [pscustomobject]@{
        Ok      = ($bad.Count -eq 0 -and $missing.Count -eq 0)
        Bad     = $bad.ToArray()
        Missing = $missing.ToArray()
    }
}

function Write-LabBoxCatalog {
    <#
    Écrit un catalogue Vagrant (format « box metadata ») par image, dans
    <magasin>\catalog\<nom avec / remplacé par ->.json. Le Vagrantfile pointe
    vers ces catalogues (box_url) : Vagrant n'interroge donc jamais HCP.
    Les URL file:/// sont construites par [Uri], qui encode correctement les
    espaces et les accents du chemin.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$StoreRoot, [Parameter(Mandatory)][string]$ArtifactsPath)
    $catalogDir = Join-Path $StoreRoot 'catalog'
    New-Item -ItemType Directory -Force -Path $catalogDir | Out-Null
    $boxes = Read-LabArtifact -Path $ArtifactsPath | Where-Object { $_.kind -eq 'box' }
    foreach ($group in ($boxes | Group-Object -Property name)) {
        $versions = foreach ($versionGroup in ($group.Group | Group-Object -Property version)) {
            $providers = foreach ($artifact in $versionGroup.Group) {
                $path = Get-LabArtifactPath -StoreRoot $StoreRoot -Artifact $artifact
                [ordered]@{
                    name                 = $artifact.provider
                    architecture         = 'amd64'
                    default_architecture = $true
                    url                  = ([Uri]$path).AbsoluteUri
                    checksum_type        = $artifact.algo
                    checksum             = $artifact.checksum
                }
            }
            [ordered]@{ version = $versionGroup.Name; providers = @($providers) }
        }
        $document = [ordered]@{ name = $group.Name; versions = @($versions) }
        $file = Join-Path $catalogDir (($group.Name -replace '/', '-') + '.json')
        $json = $document | ConvertTo-Json -Depth 6
        [IO.File]::WriteAllText($file, $json, (New-Object System.Text.UTF8Encoding $false))
        Write-Host ("  catalogue {0}" -f $file)
    }
}

function Invoke-LabStoreFetch {
    <#
    Télécharge les artefacts manquants ou corrompus, avec reprise (curl -C -),
    puis vérifie chaque somme de contrôle et écrit les catalogues.
    curl.exe est fourni avec Windows 10 (1803+) et Windows 11.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$StoreRoot, [Parameter(Mandatory)][string]$ArtifactsPath)
    $curl = Join-Path $env:SystemRoot 'System32\curl.exe'
    $failed = New-Object System.Collections.Generic.List[string]
    foreach ($artifact in Read-LabArtifact -Path $ArtifactsPath) {
        $path = Get-LabArtifactPath -StoreRoot $StoreRoot -Artifact $artifact
        $status = Get-LabArtifactStatus -Path $path -Algorithm $artifact.algo -Expected $artifact.checksum
        if ($status -eq 'ok') { Write-Host ("  OK        {0}" -f $artifact.key); continue }

        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $path) | Out-Null
        Write-Host ("  TÉLÉCHARGEMENT {0}" -f $artifact.key)
        # 1er essai : reprise d'un éventuel fichier partiel.
        & $curl -L --fail --retry 5 --retry-delay 5 --progress-bar -C - -o $path $artifact.url
        $status = Get-LabArtifactStatus -Path $path -Algorithm $artifact.algo -Expected $artifact.checksum
        if ($status -eq 'bad') {
            # Le fichier existant était complet mais faux : on repart de zéro.
            Remove-Item -LiteralPath $path -Force
            & $curl -L --fail --retry 5 --retry-delay 5 --progress-bar -o $path $artifact.url
            $status = Get-LabArtifactStatus -Path $path -Algorithm $artifact.algo -Expected $artifact.checksum
        }
        if ($status -ne 'ok') {
            Write-Host ("  ÉCHEC     {0} : téléchargement impossible ou somme de contrôle fausse." -f $artifact.key)
            Write-Host '            Si la source a disparu (HCP Vagrant fermé), importez le magasin'
            Write-Host '            depuis un autre PC : lab store import <dossier>'
            $failed.Add($artifact.key)
        }
    }
    Write-LabBoxCatalog -StoreRoot $StoreRoot -ArtifactsPath $ArtifactsPath
    return [pscustomobject]@{ Ok = ($failed.Count -eq 0); Failed = $failed.ToArray() }
}

function Copy-LabArtifactSet {
    <# Copie chaque artefact épinglé de $From vers $To en gardant l'arborescence. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$From, [Parameter(Mandatory)][string]$To,
          [Parameter(Mandatory)][string]$ArtifactsPath)
    foreach ($artifact in Read-LabArtifact -Path $ArtifactsPath) {
        $source = Get-LabArtifactPath -StoreRoot $From -Artifact $artifact
        $target = Get-LabArtifactPath -StoreRoot $To -Artifact $artifact
        if (-not (Test-Path -LiteralPath $source)) { Write-Host ("  ABSENT    {0}" -f $artifact.key); continue }
        $existing = Get-LabArtifactStatus -Path $target -Algorithm $artifact.algo -Expected $artifact.checksum
        if ($existing -eq 'ok') { Write-Host ("  DÉJÀ LÀ   {0}" -f $artifact.key); continue }
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $target) | Out-Null
        Copy-Item -LiteralPath $source -Destination $target -Force
        Write-Host ("  COPIÉ     {0}" -f $artifact.key)
    }
}

function Export-LabStore {
    <# Copie le magasin vers $Destination (clé USB, partage…), puis vérifie la copie. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$StoreRoot, [Parameter(Mandatory)][string]$Destination,
          [Parameter(Mandatory)][string]$ArtifactsPath)
    Copy-LabArtifactSet -From $StoreRoot -To $Destination -ArtifactsPath $ArtifactsPath
    return Invoke-LabStoreVerify -StoreRoot $Destination -ArtifactsPath $ArtifactsPath
}

function Import-LabStore {
    <# Copie un magasin exporté vers le magasin local, vérifie, réécrit les catalogues. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$StoreRoot,
          [Parameter(Mandatory)][string]$ArtifactsPath)
    Copy-LabArtifactSet -From $Source -To $StoreRoot -ArtifactsPath $ArtifactsPath
    $result = Invoke-LabStoreVerify -StoreRoot $StoreRoot -ArtifactsPath $ArtifactsPath
    # Les catalogues contiennent des chemins absolus propres à CE PC : on les réécrit.
    Write-LabBoxCatalog -StoreRoot $StoreRoot -ArtifactsPath $ArtifactsPath
    return $result
}

Export-ModuleMember -Function Get-LabStoreRoot, Read-LabArtifact, Get-LabArtifactPath,
    Get-LabArtifactStatus, Invoke-LabStoreVerify, Write-LabBoxCatalog, Invoke-LabStoreFetch,
    Export-LabStore, Import-LabStore
