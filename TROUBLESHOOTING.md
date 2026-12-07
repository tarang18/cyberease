# Troubleshooting CyberEase v0.1

| Problem | What to try |
| --- | --- |
| Launcher says it needs Python 3.12 | On macOS or Linux run `python3.12 --version`. On Windows run `py -3.12 --version`; if Python is directly on PATH, use `python --version`. Install a 3.12 build with pip and add Python to PATH or enable the Windows Python launcher. Open a new terminal after installing. |
| Creating the virtual environment fails on Ubuntu | Install the venv package for your Python interpreter, such as `python3.12-venv` when offered by your Ubuntu release. |
| Dependency install fails | Check that the folder is writable and internet access is available for setup. Re-run the launcher. If the environment was copied from another machine, or an import keeps failing, delete the generated `.venv` directory and let the launcher create it again. |
| Windows window closes or the launcher cannot find files | Extract the complete ZIP using **Extract All**. In File Explorer, open the extracted `CyberEase` directory. Run `start_windows.bat` from Command Prompt to see the output. |
| Port 5000 or 5001 is busy | Use the alternate URL printed by the app. If both are busy, use the override below. |
| The browser did not open | Copy the address printed by the launcher into your browser. The dashboard is HTTP on `127.0.0.1`. Keep the terminal open. |
| macOS or Linux shows a permission error for a script | From the project folder use `sh ./start_mac.command` or `sh ./start_linux.sh`. The folder must be writable for first-time setup. |
| An old sample URL is rejected | Restarting CyberEase assigns fresh sample ports. Refresh the dashboard and use one of the currently displayed sample URLs. |
| A lab HTTPS page shows a certificate warning when opened directly | Use the dashboard to scan the sample. Only the scanner trusts the temporary classroom authority. |
| Downloads disappeared | Report links are for the latest 20 scans in the running process. Run the scan again and save the report before stopping. |
| The network is unavailable | Launch once on that computer with internet while preparing for class, or use the offline wheel setup described in [README.md](README.md). Once installed, scans and browser tools work offline. |

To choose an explicit port on macOS or Linux, run the launcher with that variable set.

```sh
CYBEREASE_PORT=5050 sh ./start_mac.command
```

On Windows Command Prompt, use these two commands.

```bat
set CYBEREASE_PORT=5050
start_windows.bat
```
