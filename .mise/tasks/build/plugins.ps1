#MISE description="Build the example WASM plugins to target/plugins"
#MISE sources=["examples/plugins/**", "crates/arkham-plugin/wit/**", ".mise/tasks/build/plugins.ps1"]
#MISE outputs=["target/plugins/marker-request.wasm", "target/plugins/marker-response.wasm", "target/plugins/trap-request.wasm"]
#MISE dir="{{config_root}}"

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

New-Item -ItemType Directory -Path 'target/plugins' -Force | Out-Null
foreach ($name in 'marker-request', 'marker-response', 'trap-request') {
  $guest = "examples/plugins/$name"
  & cargo.exe build --quiet --release --target wasm32-wasip2 --manifest-path "$guest/Cargo.toml"
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

  $artifact = $name.Replace('-', '_') + '.wasm'
  Copy-Item -LiteralPath "$guest/target/wasm32-wasip2/release/$artifact" -Destination "target/plugins/$name.wasm"
}
