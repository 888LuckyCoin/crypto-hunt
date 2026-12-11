PC (Windows) takeover of the crypto hunt
=======================================
Engine: GitHub Actions fan-out (20 concurrent scan jobs) + local verifier.

Start / restart everything
--------------------------
  powershell -NoProfile -ExecutionPolicy Bypass -File C:\opt\crypto\tools\win\watchdog.ps1

The watchdog (hidden process) every 5 min:
  * restarts feed.py if it is not running
  * mirrors results to %USERPROFILE%\Downloads\crypto-hunt
  * runs verify.py (checks any new key against all 5 coins)

Manual pieces
-------------
  python  C:\opt\crypto\tools\win\feed.py --once     # one dispatch pass
  python  C:\opt\crypto\tools\win\gh_status.py       # queued/in-progress
  python  C:\opt\crypto\tools\win\cancel_active.py   # dry-run list
  python  C:\opt\crypto\tools\win\cancel_active.py --yes
  python  C:\opt\crypto\tools\win\match_audit.py     # matches per target set
  python  C:\opt\crypto\tools\win\rebuild_matches.py # split validation vs real
  C:\Users\Bitanon\AppData\Local\Programs\Python\Python313\python.exe ^
      C:\opt\crypto\tools\win\verify.py

Files
-----
  hunt\github\runs.log             coverage ledger (appended from logs)
  hunt\github\ghlogs\<runid>\      raw logs of every scan run
  hunt\github\lcg_state_win.json   pending-dispatch ledger
  hunt\github\lcg_cover_win.log    feeder log
  hunt\github\matches.txt          real union_full hits (currently 0)
  hunt\github\matches_validation.txt  victim-target validation hits (expected)
  hunt\win\feed.out                live feeder output
  hunt\win\watchdog.log            restarts
  hunt\win\verify.log              balance checks

Notes
-----
* matches against targets/victim_*.pfx8 are EXPECTED (they validate the LCG
  algorithm); only matches from pfx="" (union_full) are funded candidates.
* Python 3.14 (C:\Python) has no pip; verification uses Python 3.13 with
  bip_utils/requests/ecdsa installed.
* Power settings set to never sleep on AC so the fan-out keeps running.
