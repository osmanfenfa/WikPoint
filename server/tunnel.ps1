<#
  Exposes a locally-running WikPoint server to the internet with Cloudflare Tunnel,
  so phones and PCs on ANY network can connect. No account, domain, or port-forwarding
  needed for the quick tunnel.

  Use it in two terminals:
    Terminal 1 (the server, plain HTTP on localhost — Cloudflare adds the HTTPS):
        cd server
        ..\.venv\Scripts\python -m wikpoint_server serve --host 127.0.0.1 --port 8443
    Terminal 2 (this script):
        cd server
        .\tunnel.ps1

  It prints a public https://<random>.trycloudflare.com URL. Open that in a browser to
  reach the console, and give that URL to agents when enrolling. Do NOT pass
  --ca-fingerprint for a tunnel: Cloudflare serves a real certificate that devices
  already trust.

  The quick-tunnel URL changes each run. For a stable address, create a named tunnel on
  a Cloudflare account with your own domain (see README).
#>
param([int]$Port = 8443)
$ErrorActionPreference = "Stop"

$exe = Join-Path $env:LOCALAPPDATA "WikPointBuild\cloudflared.exe"
if (-not (Test-Path $exe)) {
    New-Item -ItemType Directory -Force -Path (Split-Path $exe) | Out-Null
    Write-Host "Downloading cloudflared..."
    $url = "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-windows-amd64.exe"
    curl.exe -fL --retry 5 --retry-all-errors -o $exe $url
    if ($LASTEXITCODE -ne 0) { throw "Download failed. Get cloudflared from https://github.com/cloudflare/cloudflared/releases" }
}

Write-Host "Starting tunnel to http://localhost:$Port ..."
Write-Host "Watch for the https://<name>.trycloudflare.com line below; that is your public URL.`n"
& $exe tunnel --url "http://localhost:$Port"
