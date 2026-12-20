#MISE description="Check every model in specs/: typecheck, exhaustive TLC, witnesses, requirement accounting"
#MISE sources=["specs/**", "docs/engineering/requirements.md", ".mise/tasks/test/specs.ps1", ".mise/tasks/quint.ps1", ".mise/test-specs.mjs", "crates/arkham-proxy/src/e2e/model.rs", "crates/arkham-proxy/src/e2e/session_model.rs", "crates/arkham-session/src/files_model.rs"]
#MISE dir="{{config_root}}"

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
& node.exe "$PSScriptRoot/../../test-specs.mjs"
exit $LASTEXITCODE
