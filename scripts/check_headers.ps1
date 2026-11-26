param(
    [string]$TargetUrl = "http://localhost:8000"
)

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "Inspecting HTTP Security Headers for: $TargetUrl" -ForegroundColor Cyan
Write-Host "=========================================================="

try {
    $resp = Invoke-WebRequest -Uri "$TargetUrl/" -Headers @{"X-Forwarded-Proto"="https"} -UseBasicParsing
    
    $headersToCheck = @(
        "Strict-Transport-Security",
        "Content-Security-Policy-Report-Only",
        "X-Content-Type-Options",
        "Referrer-Policy",
        "Permissions-Policy",
        "Cross-Origin-Opener-Policy",
        "Content-Type"
    )

    foreach ($h in $headersToCheck) {
        $val = $resp.Headers[$h]
        if ($val) {
            Write-Host "✔ [PRESENT] $h: $val" -ForegroundColor Green
        } else {
            Write-Host "✘ [MISSING] $h" -ForegroundColor Red
        }
    }

    # Server banner check
    $server = $resp.Headers["Server"]
    if (-not $server) {
        Write-Host "✔ [CLEAN] No Server header exposed" -ForegroundColor Green
    } else {
        Write-Host "✘ [WARNING] Server header exposed: $server" -ForegroundColor Yellow
    }

    # Redirect check
    Write-Host "`nTesting 301 HTTPS Redirection..." -ForegroundColor Cyan
    $redirResp = Invoke-WebRequest -Uri "$TargetUrl/health" -Headers @{"X-Forwarded-Proto"="http"; "Host"="warden.example.com"} -MaximumRedirection 0 -ErrorAction SilentlyContinue
    if ($redirResp.StatusCode -eq 301 -or $redirResp.StatusCode -eq 302) {
        Write-Host "✔ [OK] Redirected with status $($redirResp.StatusCode) to $($redirResp.Headers['Location'])" -ForegroundColor Green
    }

    # Robots check
    Write-Host "`nTesting robots.txt..." -ForegroundColor Cyan
    $robots = (Invoke-WebRequest -Uri "$TargetUrl/robots.txt" -UseBasicParsing).Content
    Write-Host $robots -ForegroundColor DarkGray
}
catch {
    Write-Host "Connection error: $_" -ForegroundColor Red
}

