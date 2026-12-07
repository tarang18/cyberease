# Working on CyberEase v0.1

- Read README.md and DEMO_GUIDE.md, then trace `launch.py` → `app.py` → `demo_site.py` and `modules/`. The project carries the original MIT license.
- Use Python 3.12. Run `sh ./start_mac.command` on macOS or `start_windows.bat` in Windows Command Prompt. Add `--no-browser` for headless runs. Use the address printed in the terminal.
- Run `.venv/bin/python -m unittest discover -s tests -v` on macOS/Linux or `.venv\Scripts\python.exe -m unittest discover -s tests -v` on Windows. The tests require local socket access for actual HTTP/TLS fixtures.
- To run optional browser verification, install `playwright` in a separate Python environment, run `python -m playwright install chromium`, then run `python tests/browser_smoke.py http://127.0.0.1:5000` in that environment. Substitute the printed URL if the port differs. Add `--screenshots DIRECTORY` to capture demo views.
- Preserve the loopback bindings and exact fixture URL validation. Keep browser inputs local, use fictional test data, and keep the dashboard free of required external services.
- Troubleshoot installation, ports and launches with TROUBLESHOOTING.md. Check real baseline and corrected responses after changing scoring or fixture settings.
- Package the source, required assets, cross-platform launchers, documentation, tests and LICENSE. Exclude `.venv`, OS metadata, Git internals, bytecode and generated reports. Verify the launch from a new extraction path containing spaces.
