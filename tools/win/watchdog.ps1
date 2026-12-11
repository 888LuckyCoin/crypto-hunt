# Keep the PC feeder and publisher alive. Restart feed.py if it died.
$py = "C:\Users\Bitanon\AppData\Local\Programs\Python\Python313\python.exe"
$root = "C:\opt\crypto"
$feed = Join-Path $root "tools\win\feed.py"
$log = Join-Path $root "hunt\win\watchdog.log"
while ($true) {
    $now = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    $running = Get-CimInstance Win32_Process -Filter "Name='python.exe'" |
        Where-Object { $_.CommandLine -like "*tools\win\feed.py*" }
    if (-not $running) {
        Start-Process -FilePath $py -ArgumentList '-u', $feed -WorkingDirectory $root `
            -WindowStyle Hidden `
            -RedirectStandardOutput (Join-Path $root "hunt\win\feed.out") `
            -RedirectStandardError (Join-Path $root "hunt\win\feed.err")
        Add-Content $log "$now restarted feeder"
    }
    & $py (Join-Path $root "tools\win\status.py") *>> (Join-Path $root "hunt\win\status.log")
    & $py (Join-Path $root "tools\win\publish.py") *>> (Join-Path $root "hunt\win\publish.log")
    & $py (Join-Path $root "tools\win\verify.py") *>> (Join-Path $root "hunt\win\verify.out")
    & $py (Join-Path $root "tools\win\watch_funded.py") *>> (Join-Path $root "hunt\win\watch_funded.out")
    Start-Sleep -Seconds 120
}
