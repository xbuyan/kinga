# Builds the browser demo's two generated files into web\.
# Run from the repository root in PowerShell.
$ErrorActionPreference = "Stop"
$out = Join-Path $PWD "web"
$goVer = "go" + (Select-String -Path go.mod -Pattern '^go (\S+)').Matches[0].Groups[1].Value
$env:GOTOOLCHAIN = $goVer; $env:GOOS = "js"; $env:GOARCH = "wasm"; $env:CGO_ENABLED = "0"
try {
    go build -trimpath -buildvcs=false -ldflags=-buildid= -o "$out\kinga.wasm" ./cmd/wasm
    if ($LASTEXITCODE -ne 0) { throw "go build failed" }
} finally {
    Remove-Item Env:GOTOOLCHAIN, Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
}
Copy-Item "$(go env GOROOT)\lib\wasm\wasm_exec.js" "$out\wasm_exec.js" -Force
$hash = (Get-FileHash "$out\kinga.wasm" -Algorithm SHA256).Hash.ToLower()
"kinga.wasm    {0:N0} bytes" -f (Get-Item "$out\kinga.wasm").Length
"wasm_exec.js  {0:N0} bytes" -f (Get-Item "$out\wasm_exec.js").Length
"sha256        $hash"
