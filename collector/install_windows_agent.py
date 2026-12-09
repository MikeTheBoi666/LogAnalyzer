"""Install the idle collector at current-user sign-in, or remove its startup link.
Run explicitly from the repository with its Windows Python environment active.
No capture starts during installation. Capture still requires an active UI session.
"""
from pathlib import Path
import argparse
import os
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT / 'collector' / 'windows_agent.py'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--configure', action='store_true', help='List interfaces before installing (selection is now in the dashboard).')
    parser.add_argument('--remove', action='store_true', help='Remove sign-in shortcut; stop the capture first.')
    args = parser.parse_args()
    if os.name != 'nt':
        parser.error('Windows only.')
    startup = Path(os.environ['APPDATA']) / 'Microsoft/Windows/Start Menu/Programs/Startup'
    shortcut = startup / 'Log Analyzer Collector.lnk'
    if args.remove:
        shortcut.unlink(missing_ok=True)
        print('Avvio automatico rimosso. Arresta la sessione e chiudi il processo agente o disconnettiti da Windows.')
        return
    pythonw = Path(sys.executable).with_name('pythonw.exe')
    if not pythonw.is_file():
        parser.error(f'pythonw.exe non trovato accanto a {sys.executable}.')
    if args.configure:
        subprocess.run([sys.executable, str(AGENT), '--configure-only'], cwd=ROOT, check=True)
    # Use environment variables for paths; do not interpolate repository paths into PowerShell code.
    env = dict(os.environ, LA_LINK=str(shortcut), LA_PYTHONW=str(pythonw), LA_AGENT=str(AGENT), LA_ROOT=str(ROOT))
    startup.mkdir(parents=True, exist_ok=True)
    command = "$s=(New-Object -ComObject WScript.Shell).CreateShortcut($env:LA_LINK); " \
        "$s.TargetPath=$env:LA_PYTHONW; $s.Arguments=('\"{0}\" --background' -f $env:LA_AGENT); " \
        "$s.WorkingDirectory=$env:LA_ROOT; $s.Description='Log Analyzer: agente locale, inattivo fino al comando della dashboard'; $s.Save()"
    subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', command], env=env, check=True)
    if not shortcut.is_file():
        raise RuntimeError('Collegamento di avvio non creato.')
    # Also start it now; the existing file lock rejects duplicate instances.
    subprocess.Popen([str(pythonw), str(AGENT), '--background'], cwd=ROOT,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    print(f'Agente registrato all’accesso Windows: {shortcut}')
    print('Non avvia catture autonomamente. Diagnostica: collector/.collector-agent.log')


if __name__ == '__main__':
    main()
