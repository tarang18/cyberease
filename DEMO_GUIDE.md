# CyberEase v0.2 classroom demo

Allow about five minutes. Start the launcher once before class so it can install dependencies. When presenting, leave the launcher window open and use the browser URL it prints.

| Time | What to show | What to say or look for |
| --- | --- | --- |
| 0:00–0:30 | Open the dashboard. | Bluebird Books is fictional. The dashboard starts **Unscanned** because it needs evidence before assigning a score. Show the **Light / Dark** toggle in the top bar. |
| 0:30–1:20 | Select **Baseline sample** and click **Run scan**. | Expect **40/100 · High Risk**, with four Medium and two Low findings, plus non-scoring defense-in-depth advisories (`Referrer-Policy`, `Permissions-Policy`, `COOP`, `SameSite`). |
| 1:20–2:10 | Expand **Missing Content-Security-Policy** and switch fix tabs (`Nginx`, `Apache`, `Express`, `Cloudflare`). | Read the evidence, business impact, action, copyable fix snippet, and verification steps. Export **PDF report**, **Markdown**, or **JSON**. |
| 2:10–2:55 | Select **Corrected sample** and click **Run scan**. | Expect **100/100 · Good**, zero findings, and the automatic **Before vs After Comparison** card showing **+60 pts · 6 fixed**. |
| 2:55–3:35 | In **Password Security**, test `Bluebird1234567!` and click **Generate passphrase**. | Expect **Weak** for predictable patterns and a **Strong estimate** with 5 green checklist ticks for the locally generated passphrase. |
| 3:35–4:15 | In **Suspicious Link Checker**, enter `http://shop.example@192.0.2.10/%6Cogin`, then `https://example.com`. | The first flags 4 signals (non-HTTPS, `@` disguise, numeric IP, escapes). Neither link is ever visited. |
| 4:15–5:00 | In **Message Phishing Helper**, paste `URGENT: Dear customer, verify your OTP immediately at https://fake.click`. | Flags 4 social-engineering triggers completely offline. |

Press **Ctrl+C** in the launcher window after the demo. Keep any reports you want before stopping. See [TROUBLESHOOTING.md](TROUBLESHOOTING.md) if the launcher or browser needs attention.
