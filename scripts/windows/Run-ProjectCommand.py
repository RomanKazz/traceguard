"""Run a PowerShell command in the local Parallels Windows 11 VM."""
import base64
import subprocess
import sys
command = sys.argv[1]
encoded = base64.b64encode(command.encode('utf-16-le')).decode('ascii')
raise SystemExit(subprocess.call(['/Applications/Parallels Desktop.app/Contents/MacOS/prlctl', 'exec', 'Windows 11', 'powershell', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', encoded]))
