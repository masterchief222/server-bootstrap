# Requires -Modules Posh-SSH
# Run as: powershell.exe -ExecutionPolicy Bypass -File setup-ssh.ps1

# Install Posh-SSH if missing
if (-not (Get-Module -ListAvailable -Name Posh-SSH)) {
    Install-Module -Force -Scope CurrentUser Posh-SSH
}

Import-Module Posh-SSH

# Get server info
$Server = Read-Host "Enter server IP or hostname"
$RootUser = "root"
$RootPass = Read-Host "Enter root password" -AsSecureString
$RootCred = New-Object System.Management.Automation.PSCredential($RootUser, $RootPass)

# Create SSH session as root
$Session = New-SSHSession -ComputerName $Server -Credential $RootCred -AcceptKey -Force
$SessionId = $Session.SessionId

if ($null -eq $Session) {
    Write-Error "Failed to connect to $Server"
    exit 1
}

# 1. Create new user "alireza"
$NewUser = "alireza"
$NewPass = Read-Host "Enter password for $NewUser (will be set on server)" -AsSecureString
$PlainPass = [System.Net.NetworkCredential]::new("", $NewPass).Password

Invoke-SSHCommand -SessionId $Session.SessionId -Command "id -u $NewUser || useradd -m -s /bin/bash $NewUser"
Invoke-SSHCommand -SessionId $Session.SessionId -Command "echo '${NewUser}:${PlainPass}' | chpasswd"
Invoke-SSHCommand -SessionId $Session.SessionId -Command "usermod -aG sudo $NewUser"

# 2. Setup .ssh directory with correct permissions
Invoke-SSHCommand -SessionId $Session.SessionId -Command "mkdir -p /home/$NewUser/.ssh"
Invoke-SSHCommand -SessionId $Session.SessionId -Command "chown -R ${NewUser}:${NewUser} /home/$NewUser/.ssh"
Invoke-SSHCommand -SessionId $Session.SessionId -Command "chmod 700 /home/$NewUser/.ssh"

# 1. Ensure .ssh exists with correct permissions
# 1. Ensure .ssh exists with correct permissions
Invoke-SSHCommand -SessionId $SessionId -Command "mkdir -p /home/$NewUser/.ssh && chown ${NewUser}:${NewUser} /home/$NewUser/.ssh && chmod 700 /home/$NewUser/.ssh"

# 2. Copy keys to /tmp and append to authorized_keys
$KeyFiles = Get-ChildItem -Path . -Filter *.pub
foreach ($Key in $KeyFiles) {
    $TempRemote = "/tmp/"
    Write-Host "Uploading $($Key.Name) to /tmp on server..."
    Set-SCPItem `
        -ComputerName $Server `
        -Credential $RootCred `
        -Path $Key.FullName `
        -Destination $TempRemote `
        -Force `
        -AcceptKey

    # Append to authorized_keys and remove temp
    $RemoteFile = "$TempRemote/$($Key.Name)"
    $Command = "cat $RemoteFile >> /home/$NewUser/.ssh/authorized_keys && rm $RemoteFile"
    Invoke-SSHCommand -SessionId $SessionId -Command $Command
}

# Fix permissions after adding keys
Invoke-SSHCommand -SessionId $SessionId -Command "chmod 600 /home/$NewUser/.ssh/authorized_keys"
Invoke-SSHCommand -SessionId $SessionId -Command "chown ${NewUser}:${NewUser} /home/$NewUser/.ssh/authorized_keys"
# 5. Disable root login in sshd_config
Invoke-SSHCommand -SessionId $SessionId -Command "sed -i 's/^PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && systemctl restart sshd"

# 6. Update local Windows ssh config
$ConfigPath = "$HOME\.ssh\config"
if (-not (Test-Path $ConfigPath)) { New-Item -ItemType File -Path $ConfigPath -Force | Out-Null }
$ServerAlias = Read-Host "Enter alias name for this server (used in ssh config)"
$ConfigEntry = @"
    Host $ServerAlias
    HostName $Server
    User $NewUser
    IdentityFile $HOME\.ssh\id_rsa
"@

Add-Content -Path $ConfigPath -Value $ConfigEntry

Write-Host "Setup complete. Now you can 'ssh $ServerAlias'"
Remove-SSHSession -SessionId $Session.SessionId
