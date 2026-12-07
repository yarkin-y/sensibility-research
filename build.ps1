# Builds both showcase samples with the Visual Studio x64 toolchain (MSVC + ml64) and runs them.
#   powershell -ExecutionPolicy Bypass -File .\showcase\build.ps1
$ErrorActionPreference = "Stop"

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vsPath = if (Test-Path $vswhere) { & $vswhere -latest -products * -property installationPath } else { $null }
if (!$vsPath) {
    $vsPath = Get-ChildItem "${env:ProgramFiles}\Microsoft Visual Studio\*\*", "${env:ProgramFiles(x86)}\Microsoft Visual Studio\*\*" -Directory -ErrorAction SilentlyContinue |
        Where-Object { Test-Path (Join-Path $_.FullName "Common7\Tools\VsDevCmd.bat") } |
        Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
}
if (!$vsPath) { throw "Visual Studio x64 C++ Build Tools not found." }
$vsDevCmd = Join-Path $vsPath "Common7\Tools\VsDevCmd.bat"

foreach ($sample in "macho-triage", "abi-thunks") {
    $src = Join-Path $PSScriptRoot $sample
    $bld = Join-Path $src "build"
    if (Test-Path $bld) { Remove-Item -Recurse -Force $bld }
    # Embedded (/Z7) debug info avoids depending on the mspdbsrv PDB server.
    $cmd = "`"$vsDevCmd`" -arch=x64 -no_logo && cmake -S `"$src`" -B `"$bld`" -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_POLICY_DEFAULT_CMP0141=NEW -DCMAKE_MSVC_DEBUG_INFORMATION_FORMAT=Embedded && cmake --build `"$bld`""
    & cmd.exe /d /s /c $cmd
    if ($LASTEXITCODE -ne 0) { throw "Build failed for $sample" }
}

& (Join-Path $PSScriptRoot "abi-thunks\build\abi-thunk-selftest.exe")
if ($LASTEXITCODE -ne 0) { throw "ABI thunk self-test failed" }
Write-Host "`nmacho-triage built: $(Join-Path $PSScriptRoot 'macho-triage\build\macho-triage.exe')"
