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

function Protect-LabSecretDir {
    <# Dossier des secrets : utilisateur courant et SYSTEM seulement, hérité par son contenu. #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$Path)
    if ($PSCmdlet.ShouldProcess($Path, 'restreindre les droits')) {
        & icacls.exe $Path /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" '*S-1-5-18:(OI)(CI)F' | Out-Null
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

    # Secrets écrits par le contrôleur (mots de passe, jetons, clé de l'AC) :
    # sans cette restriction, ils hériteraient des droits du dossier du dépôt
    # (souvent lisible par tous les utilisateurs authentifiés sur D:).
    $secrets = Join-Path $state 'secrets'
    New-Item -ItemType Directory -Force -Path $secrets | Out-Null
    Protect-LabSecretDir -Path $secrets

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
    Set-LabVagrantEnvironment $RepoRoot
    Push-Location $RepoRoot
    # Out-Host : la sortie de Vagrant s'affiche sans polluer la valeur de retour.
    try { & vagrant @Arguments | Out-Host; return $LASTEXITCODE } finally { Pop-Location }
}

function Set-LabVagrantEnvironment([string]$RepoRoot) {
    <# Profil et fournisseur du laboratoire pour les appels à Vagrant. #>
    $profileFile = Join-Path (Get-LabStateDir $RepoRoot) 'profile'
    $env:LAB_PROFILE = if (Test-Path $profileFile) { (Get-Content $profileFile -Raw).Trim() } else { 'lite' }
    $env:VAGRANT_DEFAULT_PROVIDER = Get-LabProvider $RepoRoot
}

function Get-LabRunningVm([string]$RepoRoot) {
    <# VMs réellement démarrées selon Vagrant (« vagrant status »). #>
    Set-LabVagrantEnvironment $RepoRoot
    Push-Location $RepoRoot
    try { $lines = @(& vagrant status --machine-readable) } finally { Pop-Location }
    foreach ($line in $lines) {
        $fields = "$line" -split ','
        if ($fields.Count -ge 4 -and $fields[2] -eq 'state' -and $fields[3] -eq 'running') { $fields[1] }
    }
}

function Get-LabVmBox {
    <#
    Associe chaque VM de config\lab.yml à son image (ubuntu, kali).
    Lecture ligne à ligne, sans bibliothèque YAML (absente de PowerShell 5.1) :
    lab.yml garde donc le format « une clé par ligne » dans la section vms.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)][string]$LabYmlPath)
    $map = @{}
    $inVms = $false; $current = $null
    foreach ($line in Get-Content -LiteralPath $LabYmlPath -Encoding UTF8) {
        if ($line -match '^vms:\s*$') { $inVms = $true; continue }
        if ($inVms -and $line -match '^\S') { break }               # section suivante
        if (-not $inVms) { continue }
        if ($line -match '^  ([A-Za-z0-9_-]+):\s*$') { $current = $Matches[1]; continue }
        if ($current -and $line -match '^    box:\s*([A-Za-z0-9_-]+)') { $map[$current] = $Matches[1] }
    }
    return $map
}

function Get-LabRequiredBoxKey {
    <#
    Clés d'artefacts nécessaires pour démarrer les VMs demandées ($Only, ou
    toutes) avec l'hyperviseur courant : seulement les images (pas les paquets
    Splunk, vérifiés au provisionnement), et seulement pour cet hyperviseur.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)][string]$RepoRoot, [Parameter(Mandatory)][string]$ArtifactsPath,
          [string[]]$Only)
    $boxes = Get-LabVmBox -LabYmlPath (Join-Path $RepoRoot 'config\lab.yml')
    $names = if ($Only) { $Only } else { $boxes.Keys }
    $types = @($names | ForEach-Object { $boxes[$_] } | Where-Object { $_ } | Sort-Object -Unique)
    $provider = Get-LabProvider $RepoRoot
    return @(Read-LabArtifact -Path $ArtifactsPath | Where-Object {
        $_.kind -eq 'box' -and $_.provider -eq $provider -and ($types -contains $_.key.Split('-')[0])
    } | ForEach-Object { $_.key })
}

function Invoke-LabUp {
    <#
    Crée/démarre les VMs. Refuse de démarrer si une image nécessaire manque
    ou est corrompue (message clair plutôt qu'une erreur Vagrant obscure).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$RepoRoot, [string]$SizeProfile, [string[]]$Only, [string]$ArtifactsPath)
    $state = Get-LabStateDir $RepoRoot
    $storeRoot = Get-LabStoreRoot
    Write-Host 'Vérification des images nécessaires :'
    $keys = @(Get-LabRequiredBoxKey -RepoRoot $RepoRoot -ArtifactsPath $ArtifactsPath -Only $Only)
    $store = Invoke-LabStoreVerify -StoreRoot $storeRoot -ArtifactsPath $ArtifactsPath -Keys $keys
    if ($keys.Count -eq 0 -or -not $store.Ok) {
        Write-Host "ERREUR : magasin d'artefacts incomplet : lancez « lab store fetch »."
        return 1
    }
    # Catalogues réécrits à chaque fois : ils contiennent le chemin absolu du
    # magasin, qui peut différer d'un PC à l'autre.
    Write-LabBoxCatalog -StoreRoot $storeRoot -ArtifactsPath $ArtifactsPath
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

function Get-LabActiveVm([string]$RepoRoot) {
    <# VMs démarrées par « lab up --only » ; tableau vide = toutes. #>
    $file = Join-Path (Get-LabStateDir $RepoRoot) 'active-vms'
    if (-not (Test-Path $file)) { return @() }
    $value = (Get-Content $file -Raw).Trim()
    if (-not $value -or $value -eq 'all') { return @() }
    return @($value -split ',')
}

function Invoke-LabAttack {
    <#
    « lab attack » : enchaînement de sécurité du cahier (§ 4.7), sans raccourci :
      1. isolement des VMs RÉELLEMENT démarrées (et non de la dernière liste
         « lab up --only » : une VM démarrée hors liste ne serait sinon ni
         isolée ni vérifiée) ;
      2. instantané « pre-attack » de ces VMs, puis marqueur daté ;
      3. preuve d'isolement (échoue si une VM ne répond pas ou sort encore),
         faite après l'instantané pour être fraîche au départ de la campagne ;
      4. campagne sur le contrôleur (le lanceur revérifie la preuve avant
         chaque scénario).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$RepoRoot, [string[]]$Arguments)
    # @() : sous Windows PowerShell 5.1, une seule VM serait sinon une chaîne.
    $vms = @(Get-LabRunningVm $RepoRoot)
    if ($vms.Count -eq 0) {
        Write-Host "Aucune VM démarrée : aucune attaque n'est lancée."
        return 1
    }
    $state = Get-LabStateDir $RepoRoot
    New-Item -ItemType Directory -Force -Path $state | Out-Null
    Set-Content -Path (Join-Path $state 'active-vms') -Value ($vms -join ',') -Encoding ASCII
    Write-Host "== 1/4 Isolement du laboratoire ($($vms -join ', '))"
    if ((Invoke-LabRemote -RepoRoot $RepoRoot -Arguments @('isolate.yml')) -ne 0) { return 1 }
    Write-Host '== 2/4 Instantané préalable (pre-attack)'
    foreach ($vm in $vms) {
        if ((Invoke-LabVagrant -RepoRoot $RepoRoot -Arguments @('snapshot', 'save', '--force', $vm, 'pre-attack')) -ne 0) { return 1 }
    }
    $snapDir = Join-Path $state 'snapshots'
    New-Item -ItemType Directory -Force -Path $snapDir | Out-Null
    $marker = [ordered]@{
        name    = 'pre-attack'
        created = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        vms     = $vms
    }
    # Sans BOM : le marqueur est lu par Python sur le contrôleur.
    [IO.File]::WriteAllText((Join-Path $snapDir 'pre-attack.json'), ($marker | ConvertTo-Json), (New-Object Text.UTF8Encoding $false))
    Write-Host "== 3/4 Preuve d'isolement"
    if ((Invoke-LabRemote -RepoRoot $RepoRoot -Arguments @('verify/isolation.yml')) -ne 0) {
        Write-Host "Isolement non vérifié : aucune attaque n'est lancée."
        return 1
    }
    Write-Host '== 4/4 Campagne d''attaque'
    return (Invoke-LabRemote -RepoRoot $RepoRoot -Arguments (@('--attack') + $Arguments))
}

function Show-LabCredential {
    <#
    « lab creds » : adresses et identifiants des interfaces web, lus dans
    .lab\secrets (générés par Ansible). Les noms d'utilisateur correspondent à
    ansible/inventory/group_vars/all/soc.yml.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$RepoRoot)
    $secrets = Join-Path (Get-LabStateDir $RepoRoot) 'secrets'
    $suffix = '.Aa9'   # lab_password_suffix (group_vars/all/secrets.yml)
    $services = @(
        @{ Name = 'Splunk';  Url = 'https://192.168.20.30:8000'; User = 'admin';               Secret = 'splunk_admin' },
        @{ Name = 'Grafana'; Url = 'https://192.168.20.40:3000'; User = 'admin';               Secret = 'grafana_admin' },
        @{ Name = 'IRIS';    Url = 'https://192.168.20.50';      User = 'administrator';       Secret = 'iris_admin' },
        @{ Name = 'MISP';    Url = 'https://192.168.20.60';      User = 'admin@soc-lab.local'; Secret = 'misp_admin' }
    )
    foreach ($s in $services) {
        $file = Join-Path $secrets $s.Secret
        $password = if (Test-Path $file) { (Get-Content $file -Raw).Trim().Split(' ')[0] + $suffix } else { '(pas encore généré)' }
        Write-Host ('{0,-8} {1,-28} {2,-20} {3}' -f $s.Name, $s.Url, $s.User, $password)
    }
    $ca = Join-Path $secrets 'pki\ca.crt'
    if (Test-Path $ca) { Write-Host "`nAC du laboratoire : $ca (« lab trust » l'ajoute au navigateur)" }
}

function Install-LabTrust {
    <# « lab trust » : fait confiance à l'AC du labo pour l'utilisateur courant (pas d'admin). #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$RepoRoot)
    $ca = Join-Path (Get-LabStateDir $RepoRoot) 'secrets\pki\ca.crt'
    if (-not (Test-Path $ca)) { Write-Host "AC introuvable : provisionner d'abord le laboratoire (lab up)."; return 1 }
    if ($PSCmdlet.ShouldProcess($ca, 'ajouter aux autorités racines de l''utilisateur')) {
        Import-Certificate -FilePath $ca -CertStoreLocation Cert:\CurrentUser\Root | Out-Null
        Write-Host 'AC du laboratoire ajoutée (magasin de l''utilisateur courant).'
    }
    return 0
}

function Uninstall-LabTrust {
    <# « lab untrust » : retire l'AC du laboratoire des autorités racines de l'utilisateur (fin du projet). #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$RepoRoot)
    $ca = Join-Path (Get-LabStateDir $RepoRoot) 'secrets\pki\ca.crt'
    # Par empreinte si le certificat est encore là, sinon par nom (AC recréée, dépôt supprimé…).
    $found = if (Test-Path $ca) {
        $thumb = (New-Object Security.Cryptography.X509Certificates.X509Certificate2 $ca).Thumbprint
        @(Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Thumbprint -eq $thumb })
    } else {
        @(Get-ChildItem Cert:\CurrentUser\Root | Where-Object { $_.Subject -like '*AC du laboratoire SOC ENICarthage*' })
    }
    if ($found.Count -eq 0) { Write-Host 'AC du laboratoire absente du magasin : rien à retirer.'; return 0 }
    foreach ($cert in $found) {
        if ($PSCmdlet.ShouldProcess($cert.Subject, 'retirer des autorités racines de l''utilisateur')) {
            Remove-Item -Path "Cert:\CurrentUser\Root\$($cert.Thumbprint)"
        }
    }
    Write-Host "AC du laboratoire retirée ($($found.Count) certificat(s))."
    return 0
}

Export-ModuleMember -Function Set-LabDefaultEnvironment, Test-LabPrerequisite, Initialize-LabState,
    Invoke-LabInit, Invoke-LabVagrant, Invoke-LabUp, Invoke-LabRemote, Get-LabProvider,
    Get-LabActiveVm, Get-LabRunningVm, Invoke-LabAttack, Show-LabCredential, Install-LabTrust,
    Uninstall-LabTrust
