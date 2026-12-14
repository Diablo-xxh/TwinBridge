Set-Location $PSScriptRoot
$cc='C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
foreach($t in 'Check','Tests'){
& $cc /nologo /nowarn:0162,0429 /target:exe /main:$t /out:check.exe bridge.cs Pairing.cs check.cs inputtest.cs
if($LASTEXITCODE){throw 'compile'}
.\check.exe
if($LASTEXITCODE){throw 'test'}
}
