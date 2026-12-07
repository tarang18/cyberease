# CyberEase v0.1 classroom demo

Allow about four minutes. Start the launcher once before class so it can install dependencies. When presenting, leave the launcher window open and use the browser URL it prints.

| Time | What to show | What to say or look for |
| --- | --- | --- |
| 0:00–0:30 | Open the dashboard. | Bluebird Books is fictional. The dashboard starts **Unscanned** because it needs evidence before assigning a score. |
| 0:30–1:20 | Select **Baseline sample** and click **Run scan**. | Expect **40/100 · High Risk**, with four Medium and two Low findings. HTTP returned 200 without a redirect. HTTPS worked, but the response lacked four security headers and two attributes on the fictional session cookie. |
| 1:20–2:05 | Expand **Missing Content-Security-Policy** or the cookie finding. | Read the evidence, business impact, action and verification steps. Click **PDF report** or **Markdown** to download the baseline record. |
| 2:05–2:50 | Select **Corrected sample** and click **Run scan**. | Expect **100/100 · Good** and zero findings. The HTTP response now returns a 308 redirect and the HTTPS response has the expected headers and cookie flags. The score describes this set of classroom checks. |
| 2:50–3:25 | In **Password Security**, enter the fictional examples `Bluebird1234567!` and `Maple!Cedar?Orbit7`. | Expect **Weak** for the predictable sequence and a **Strong estimate** for the second example. The browser makes the assessment locally. |
| 3:25–4:00 | In **Suspicious Link Checker**, enter `http://shop.example@192.0.2.10/%6Cogin` and click **Check link**. Then try `https://example.com`. | The first example has four signals, including a numeric destination after the `@`. The second returns no matching signals. Neither is visited. |

Press **Ctrl+C** in the launcher window after the demo. Keep any reports you want before stopping. See [TROUBLESHOOTING.md](TROUBLESHOOTING.md) if the launcher or browser needs attention.
