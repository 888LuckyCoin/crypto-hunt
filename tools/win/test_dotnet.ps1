$r = [System.Random]::new(0)
$a = @()
1..4 | ForEach-Object { $a += $r.Next() }
"seed0: " + ($a -join ',')
$b = [System.Random]::new(42)
$c = @()
1..4 | ForEach-Object { $c += $b.Next() }
"seed42: " + ($c -join ',')
$z = [System.Random]::new(42)
$buf = New-Object byte[] 32
$z.NextBytes($buf)
"seed42bytes: " + (($buf | ForEach-Object { $_.ToString('x2') }) -join '')
