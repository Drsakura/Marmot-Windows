param([switch]$Test,[switch]$Installer,[switch]$WithSingBox,[switch]$SignUpdate)
$ErrorActionPreference='Stop'
Push-Location $PSScriptRoot
try {
    $llvm=Get-ChildItem .tools -Filter 'llvm-mingw-*' -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($llvm -and (Test-Path .tools/cargo/bin/cargo.exe)) {
        $env:CARGO_HOME="$PWD\.tools\cargo"
        $env:RUSTUP_HOME="$PWD\.tools\rustup"
        $env:PATH="$env:CARGO_HOME\bin;$($llvm.FullName)\bin;$env:PATH"
        $env:CARGO_ENCODED_RUSTFLAGS=(@('-Clink-self-contained=no','-Clinker=x86_64-w64-mingw32-clang.exe','-Cdlltool=llvm-dlltool.exe',"-Lnative=$PWD\.tools\gcc-libs") -join [char]31)
    }
    if ($Test) {
        cargo test --release --locked --manifest-path src-tauri/Cargo.toml
        if ($LASTEXITCODE) { throw 'Rust tests failed' }
    }
    cargo build --release --locked --manifest-path src-tauri/Cargo.toml
    if ($LASTEXITCODE) { throw 'Cargo build failed' }
    $version=(Get-Content -Raw src-tauri/tauri.conf.json | ConvertFrom-Json).version
    if ($version -notmatch '^\d+\.\d+\.\d+$') { throw "Invalid version" }
    $outDir="dist/v$version"
    $suffix=if($WithSingBox){'-local'}else{''}
    $to="$outDir/Tuboshu-$version$suffix-win-x64"
    New-Item -ItemType Directory -Force "$to/licenses" | Out-Null
    Copy-Item -LiteralPath src-tauri/target/release/tuboshu.exe -Destination "$to/Tuboshu.exe" -Force
    if(Test-Path src-tauri/target/release/WebView2Loader.dll) {
        Copy-Item -LiteralPath src-tauri/target/release/WebView2Loader.dll -Destination $to -Force
    }
    Copy-Item -LiteralPath engine/LICENSE,engine/NOTICE,engine/DEFAULT-RULES-NOTICE.txt,engine/THIRD-PARTY-LICENSES.txt -Destination "$to/licenses" -Force
    Copy-Item -LiteralPath README.md -Destination $to -Force
    $expected=@('Tuboshu.exe','WebView2Loader.dll','README.md','licenses/LICENSE','licenses/NOTICE','licenses/DEFAULT-RULES-NOTICE.txt','licenses/THIRD-PARTY-LICENSES.txt')
    if ($WithSingBox) {
        $sb='.tools/sing-box-1.14.11-windows-amd64'
        if ((Get-FileHash -LiteralPath "$sb/sing-box.exe").Hash -ne '221a7ecb4e3caa723f77976ed4e085d625f54d776d1425492aeef4a90cb814d6') { throw 'Unexpected sing-box build' }
        if ((Get-FileHash -LiteralPath "$sb/libcronet.dll").Hash -ne '605af9efeb8daeab3926f6c3f34e0f075edf31645e2952be2e2a5dca13a97fc2') { throw 'Unexpected Cronet build' }
        Copy-Item -LiteralPath "$sb/sing-box.exe","$sb/libcronet.dll" -Destination $to -Force
        Copy-Item -LiteralPath "$sb/LICENSE" -Destination "$to/licenses/sing-box-LICENSE" -Force
        $expected+=@('sing-box.exe','libcronet.dll','licenses/sing-box-LICENSE')
    }
    $actual=Get-ChildItem -Path $to -File -Force -Recurse | ForEach-Object {[IO.Path]::GetRelativePath((Resolve-Path $to).Path,$_.FullName).Replace('\','/')}
    if (Compare-Object $expected $actual) { throw "Unexpected files in the portable package. Check $to" }
    Compress-Archive -LiteralPath $to -DestinationPath "$to.zip" -Force
    $outputs=@("$to.zip")
    if($Installer){
        $nsis='.tools/nsis/nsis-3.11/makensis.exe'
        if (!(Test-Path $nsis)) { $nsis=(Get-Command makensis.exe -ErrorAction Stop).Source }
        $flags=@()
        if($WithSingBox){$flags+='/DWITH_SING_BOX'}
        & $nsis @flags /V2 /INPUTCHARSET UTF8 "/DVERSION=$version" "/DSUFFIX=$suffix" installer/tuboshu.nsi
        if ($LASTEXITCODE) { throw 'NSIS failed' }
        $outputs+="$outDir/Tuboshu-$version$suffix-setup-x64.exe"
    }
    if ($SignUpdate) {
        if ($WithSingBox) { throw 'Use the public build for signed updates, without -WithSingBox' }
        & "$PSScriptRoot/tools/sign-update.ps1" -Exe "$to/Tuboshu.exe" -Version $version
        cargo test --release --locked --manifest-path src-tauri/Cargo.toml -- --ignored --exact update::tests::signed_artifacts
        if ($LASTEXITCODE) { throw 'Update signature or payload verification failed' }
        $outputs+=@("$outDir/Tuboshu-$version-update-x64.bin","$outDir/Tuboshu-update-x64.json")
    }
    $hashes=foreach ($file in $outputs) {((Get-FileHash $file).Hash.ToLower()+'  '+(Split-Path $file -Leaf))}
    $hashes | Set-Content "$outDir/Tuboshu-$version$suffix-SHA256SUMS.txt" -Encoding ascii
    $hashes
} finally {Pop-Location}
