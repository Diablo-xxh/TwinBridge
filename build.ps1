$ErrorActionPreference='Stop'
Set-Location $PSScriptRoot
& "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319\csc.exe" /nologo /target:winexe /optimize+ /platform:x64 /r:System.Security.dll /out:TwinBridge.exe bridge.cs Pairing.cs
if($LASTEXITCODE){throw 'build failed'}
