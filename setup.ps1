#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Left','Right')][string]$Side,
    [string]$RightAddress,
    [string]$PeerFingerprint,
    [switch]$ShareClipboard
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$base = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'TwinBridgeCommunity'
$other = if ($Side -eq 'Left') { 'Right' } else { 'Left' }
if (Test-Path (Join-Path $base "$other\device.bin")) {
    throw "此账户已配置为 $other。请先按 README 备份并重置配对。"
}
$root = Join-Path $base $Side
[IO.Directory]::CreateDirectory($root) | Out-Null
$device = Join-Path $root 'device.bin'
$scope = [Security.Cryptography.DataProtectionScope]::CurrentUser
if (Test-Path -LiteralPath $device) {
    $private = [Security.Cryptography.ProtectedData]::Unprotect([IO.File]::ReadAllBytes($device), $null, $scope)
    $key = [Security.Cryptography.CngKey]::Import($private,[Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob)
    $ec = [Security.Cryptography.ECDiffieHellmanCng]::new($key)
    $key.Dispose()
} else {
    $ec = [Security.Cryptography.ECDiffieHellmanCng]::new(256)
    $private = $ec.Key.Export([Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob)
    [IO.File]::WriteAllBytes($device,[Security.Cryptography.ProtectedData]::Protect($private,$null,$scope))
}
$sha = [Security.Cryptography.SHA256]::Create()
try {
    $fingerprint = [Convert]::ToBase64String($sha.ComputeHash($ec.PublicKey.ToByteArray()))
} finally {
    $sha.Dispose()
    $ec.Dispose()
    [Array]::Clear($private,0,$private.Length)
}
Write-Host "本机公钥指纹 ($Side)"
Write-Output $fingerprint
if (!$PeerFingerprint) {
    Write-Host '在另一台电脑执行第一步，再按 README 交换指纹。'
    return
}
$peer = $PeerFingerprint.Trim()
if ($peer -ceq $fingerprint -or [Convert]::FromBase64String($peer).Length -ne 32) {
    throw '请填写对方的完整公钥指纹。'
}
$peerFile = Join-Path $root 'peer.txt'
if ((Test-Path $peerFile) -and [IO.File]::ReadAllText($peerFile).Trim() -cne $peer) {
    throw '已配对的设备指纹不一致。请先核对设备并按 README 重置配对。'
}
if ($Side -eq 'Left') {
    $addr = [Net.IPAddress]::Parse($RightAddress)
    if ($addr.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {throw '需要右侧电脑的 IPv4 地址。'}
    [IO.File]::WriteAllText((Join-Path $root 'address.txt'),$addr.ToString())
}
[IO.File]::WriteAllText($peerFile,$peer)
$flag = Join-Path $root 'clipboard.enabled'
if ($ShareClipboard) {
    [IO.File]::WriteAllText($flag,'enabled')
} elseif (Test-Path -LiteralPath $flag) {
    Remove-Item -LiteralPath $flag
}
Write-Host '本机配置已保存。完成两端配置后启动 TwinBridge.exe。'
