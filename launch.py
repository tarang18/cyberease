"""Create the local environment, install changes, then start the classroom demo."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import venv

ROOT = Path(__file__).resolve().parent
ENV = ROOT / ".venv"
REQUIREMENTS = ROOT / "requirements.txt"


def main():
    if sys.version_info < (3, 11):
        print("CyberEase needs Python 3.11 or newer. Install it from python.org and run the launcher again.")
        return 1

    python = ENV / ("Scripts/python.exe" if sys.platform == "win32" else "bin/python")
    marker = ENV / ".cyberease-dependencies"
    try:
        if not python.is_file():
            print("Creating the local Python environment...", flush=True)
            venv.create(ENV, with_pip=True)
        runtime = subprocess.check_output([str(python), "--version"], text=True).strip()
        if not runtime.startswith(("Python 3.11.", "Python 3.12.", "Python 3.13.", "Python 3.14.")):
            raise ValueError("The .venv folder uses an unsupported Python version. Remove .venv and retry.")
        fingerprint = hashlib.sha256(REQUIREMENTS.read_bytes()).hexdigest()
        if not marker.is_file() or marker.read_text(encoding="utf-8") != fingerprint:
            print("Installing CyberEase dependencies. The first launch may take a minute.", flush=True)
            subprocess.run([
                str(python), "-m", "pip", "--disable-pip-version-check",
                "install", "-r", str(REQUIREMENTS),
            ], cwd=ROOT, check=True)
            marker.write_text(fingerprint, encoding="utf-8")
    except KeyboardInterrupt:
        return 130
    except (OSError, subprocess.CalledProcessError, ValueError) as error:
        print(f"CyberEase setup failed: {error}\nSee TROUBLESHOOTING.md for recovery steps.")
        return 1

    try:
        command = [str(python), str(ROOT / "app.py"), *sys.argv[1:]]
        if sys.platform == "win32":
            return subprocess.call(command, cwd=ROOT)
        # On Unix the app takes over the launcher process and receives Ctrl+C directly.
        os.execv(command[0], command)
    except KeyboardInterrupt:
        return 0
    except OSError as error:
        print(f"CyberEase could not start Python: {error}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
