# =============================================================================
# Lab.psm1 : cycle de vie du laboratoire (hôte Windows)
# =============================================================================
# - lab init : vérifie l'hôte, crée la clé SSH du laboratoire, détecte
#   l'hyperviseur ; REJOUABLE sans rien casser ;
# - lab up/halt/destroy/status/ssh/snapshot/restore : appels à Vagrant ;
# - lab run/test : exécution d'Ansible sur le contrôleur, via SSH sur le
#   réseau d'administration (fonctionne même quand le NAT est coupé).
# L'état local vit dans .lab\ (ignoré par Git : il contient la clé privée).
# =============================================================================
Set-StrictMode -Version Latest

$script:ControllerAdminIp = '192.168.99.5'
$script:LabSubnets = @('192.168.10.', '192.168.20.', '192.168.99.')

function Get-LabStateDir([string]$RepoRoot) { return (Join-Path $RepoRoot '.lab') }

function Set-LabDefaultEnvironment {
    <# Garantit que Vagrant et le magasin restent sur D: dans ce processus. #>
    [CmdletBinding(SupportsShouldProcess)]
    param()
    if ($PSCmdlet.ShouldProcess('environnement du processus', 'définir VAGRANT_HOME et LAB_STORE')) {
        if (-not $env:VAGRANT_HOME) { $env:VAGRANT_HOME = 'D:\vagrant.d' }
        if (-not $env:LAB_STORE) { $env:LAB_STORE = 'D:\lab-store' }
        if (-not (Get-Command vagrant -ErrorAction SilentlyContinue) -and (Test-Path 'D:\Tools\Vagrant\bin')) {
            $env:Path = 'D:\Tools\Vagrant\bin;' + $env:Path
        }
    }
}

function Get-LabVmwareVersion {
    <# Version de VMware Workstation (registre 32 et 64 bits), ou $null. #>
    [CmdletBinding()]
    param()
    foreach ($key in @('HKLM:\SOFTWARE\WOW6432Node\VMware, Inc.\VMware Workstation',
                       'HKLM:\SOFTWARE\VMware, Inc.\VMware Workstation')) {
        $item = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
        if ($item -and ($item.PSObject.Properties.Name -contains 'InstallPath')) {
            $exe = Join-Path $item.InstallPath 'vmware.exe'
            if (Test-Path $exe) { return [version](Get-Item $exe).VersionInfo.ProductVersion.Split(' ')[0] }
        }
    }
    return $null
}

function Test-LabPrerequisite {
    <#
    Vérifie l'hôte. Renvoie la liste des erreurs bloquantes (vide = OK) et
    affiche les avertissements. Chaque message indique comment corriger.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([switch]$AllowC)
    $errors = New-Object System.Collections.Generic.List[string]

    $vagrant = Get-Command vagrant -ErrorAction SilentlyContinue
    if (-not $vagrant) {
        $errors.Add('Vagrant introuvable : voir docs\fr\installation-hote.md')
    } else {
        $version = (& vagrant --version) -replace '[^0-9.]', ''
        if (-not $version.StartsWith('2.4.')) { $errors.Add("Vagrant $version détecté, 2.4.x attendu") }
    }

    if (Get-Service VagrantVMware -ErrorAction SilentlyContinue) {
        $plugins = (& vagrant plugin list) -join "`n"
        if ($plugins -notmatch 'vagrant-vmware-desktop') {
            $errors.Add('Plugin manquant : vagrant plugin install vagrant-vmware-desktop --plugin-version 3.0.5')
        }
        $vmware = Get-LabVmwareVersion
        if ($vmware -and $vmware.Major -ge 26) {
            Write-Host "  ATTENTION VMware Workstation $vmware : appliquez le correctif de registre (docs\fr\installation-hote.md)."
        }
    }

    foreach ($name in @('VAGRANT_HOME', 'LAB_STORE')) {
        $value = [Environment]::GetEnvironmentVariable($name)
        if ($value -and $value.ToUpper().StartsWith('C:') -and -not $AllowC) {
            $errors.Add("$name pointe vers C: ($value) : placez-le sur D: (ou utilisez --allow-c)")
        }
    }

    # Collision de sous-réseaux : une carte NON virtuelle (Wi-Fi, VPN…) qui
    # utiliserait déjà 192.168.10/20/99 rendrait le laboratoire injoignable.
    $collisions = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {
        $address = $_.IPAddress
        ($script:LabSubnets | Where-Object { $address.StartsWith($_) }) -and
        ($_.InterfaceAlias -notmatch '^(VMware Network Adapter|VirtualBox Host-Only)')
    }
    foreach ($c in @($collisions)) {
        $errors.Add("Le réseau du laboratoire est déjà utilisé par « $($c.InterfaceAlias) » ($($c.IPAddress))")
    }

    if ((Get-CimInstance Win32_ComputerSystem).HypervisorPresent) {
        Write-Host '  ATTENTION Hyper-V est actif (Docker Desktop / WSL2) : VMware tourne en mode WHP, plus lent.'
    }
    if (Get-Process -Name 'Docker Desktop' -ErrorAction SilentlyContinue) {
        Write-Host '  ATTENTION Docker Desktop est lancé : quittez-le pour libérer de la mémoire.'
    }
    return $errors.ToArray()
}

function Protect-LabPrivateKey {
    <# Restreint la clé privée à l'utilisateur courant (exigence d'OpenSSH). #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$Path)
    if ($PSCmdlet.ShouldProcess($Path, 'restreindre les droits')) {
        # Contrôle total pour le seul propriétaire : OpenSSH l'accepte, et
        # l'utilisateur peut encore supprimer la clé (.lab\) s'il le souhaite.
        & icacls.exe $Path /inheritance:r /grant:r "$($env:USERNAME):F" | Out-Null
    }
}

function Initialize-LabState {
    <# Crée .lab\ : clé SSH (SEULEMENT si absente) et fournisseur détecté. #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$RepoRoot)
    $state = Get-LabStateDir $RepoRoot
    $sshDir = Join-Path $state 'ssh'
    $key = Join-Path $sshDir 'id_ed25519'
    if (-not $PSCmdlet.ShouldProcess($state, 'initialiser l''état local')) { return }
    New-Item -ItemType Directory -Force -Path $sshDir | Out-Null

    if (Test-Path $key) {
        Write-Host '  OK        clé SSH du laboratoire déjà présente (conservée)'
    } else {
        # -N '""' : clé sans phrase de passe, car utilisée par l'automatisation.
        & ssh-keygen.exe -q -t ed25519 -N '""' -C 'soc-lab' -f $key | Out-Null
        Write-Host '  CRÉÉ      clé SSH du laboratoire'
    }
    Protect-LabPrivateKey -Path $key

    $provider = if (Get-Service VagrantVMware -ErrorAction SilentlyContinue) { 'vmware_desktop' }
                elseif (Get-Command VBoxManage -ErrorAction SilentlyContinue) { 'virtualbox' }
                else { '' }
    if (-not $provider) { throw 'Aucun hyperviseur pris en charge détecté (VMware + utilitaire Vagrant, ou VirtualBox).' }
    Set-Content -Path (Join-Path $state 'provider') -Value $provider -Encoding ASCII
    Write-Host "  OK        fournisseur : $provider"
}

function Invoke-LabInit {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$RepoRoot, [switch]$AllowC)
    Write-Host 'Vérification de l''hôte :'
    # @() : une fonction qui renvoie une liste vide renvoie en fait $null.
    $errors = @(Test-LabPrerequisite -AllowC:$AllowC)
    if ($errors.Count -gt 0) {
        foreach ($e in $errors) { Write-Host "  ERREUR    $e" }
        return $false
    }
    Write-Host '  OK        prérequis'
    Initialize-LabState -RepoRoot $RepoRoot
    return $true
}

function Get-LabProvider([string]$RepoRoot) {
    $file = Join-Path (Get-LabStateDir $RepoRoot) 'provider'
    if (-not (Test-Path $file)) { throw 'Laboratoire non initialisé : lancez « lab init ».' }
    return (Get-Content $file -Raw).Trim()
}

function Invoke-LabVagrant {
    <# Lance Vagrant dans le dépôt avec le profil et le fournisseur du labo. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$RepoRoot, [string[]]$Arguments)
    $profileFile = Join-Path (Get-LabStateDir $RepoRoot) 'profile'
    $env:LAB_PROFILE = if (Test-Path $profileFile) { (Get-Content $profileFile -Raw).Trim() } else { 'lite' }
    $env:VAGRANT_DEFAULT_PROVIDER = Get-LabProvider $RepoRoot
    Push-Location $RepoRoot
    # Out-Host : la sortie de Vagrant s'affiche sans polluer la valeur de retour.
    try { & vagrant @Arguments | Out-Host; return $LASTEXITCODE } finally { Pop-Location }
}

function Invoke-LabUp {
    <#
    Crée/démarre les VMs. Refuse de démarrer si le magasin d'artefacts est
    incomplet (message clair plutôt qu'une erreur Vagrant obscure).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$RepoRoot, [string]$SizeProfile, [string[]]$Only, [string]$ArtifactsPath)
    $state = Get-LabStateDir $RepoRoot
    Write-Host 'Vérification du magasin d''artefacts :'
    $store = Invoke-LabStoreVerify -StoreRoot (Get-LabStoreRoot) -ArtifactsPath $ArtifactsPath
    if (-not $store.Ok) {
        Write-Host "ERREUR : magasin d'artefacts incomplet : lancez « lab store fetch »."
        return 1
    }
    New-Item -ItemType Directory -Force -Path $state | Out-Null
    if ($SizeProfile) { Set-Content -Path (Join-Path $state 'profile') -Value $SizeProfile -Encoding ASCII }
    # Liste des VMs actives, utilisée par Ansible (--limit) ; « all » = toutes.
    $active = if ($Only) { $Only -join ',' } else { 'all' }
    Set-Content -Path (Join-Path $state 'active-vms') -Value $active -Encoding ASCII
    $arguments = @('up') + @($Only | Where-Object { $_ })
    return (Invoke-LabVagrant -RepoRoot $RepoRoot -Arguments $arguments)
}

function Invoke-LabRemote {
    <#
    Exécute lab-run sur le contrôleur par SSH, via le réseau d'administration
    (192.168.99.5) : ce chemin reste disponible après la coupure du NAT.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$RepoRoot, [string[]]$Arguments)
    $sshDir = Join-Path (Get-LabStateDir $RepoRoot) 'ssh'
    $sshArgs = @(
        '-i', (Join-Path $sshDir 'id_ed25519'),
        '-o', ('UserKnownHostsFile=' + (Join-Path $sshDir 'known_hosts')),
        '-o', 'StrictHostKeyChecking=accept-new',
        "vagrant@$script:ControllerAdminIp",
        '/opt/lab/bin/lab-run'
    ) + @($Arguments | ForEach-Object { "'" + ($_ -replace "'", "'\''") + "'" })
    & ssh.exe @sshArgs | Out-Host
    return $LASTEXITCODE
}

Export-ModuleMember -Function Set-LabDefaultEnvironment, Test-LabPrerequisite, Initialize-LabState,
    Invoke-LabInit, Invoke-LabVagrant, Invoke-LabUp, Invoke-LabRemote, Get-LabProvider
