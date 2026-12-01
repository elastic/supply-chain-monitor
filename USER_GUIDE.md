# Supply Chain Monitor: user guide

Use this guide if the prerequisites are already installed. Run the commands in Bash from the repository root, with your project's Python environment active.

## 1. Check the tools

```bash
export PATH="$HOME/.local/bin:$HOME/.dotnet/tools:$PATH"
agent --version
ilspycmd --version
agent status
```

The `agent` checks are for Cursor (default) only. If Cursor reports that you are not authenticated, run `agent login` before starting the monitor. Only monitor packages you are permitted to submit to your chosen provider.

**Use Copilot instead of Cursor:** In the project's Python **3.11+** environment, install the optional SDK and matching native runtime:

```bash
python3 -m pip install -r requirements-copilot.txt
python3 -m copilot download-runtime
```

The isolated runtime uses a temporary Copilot home and disables the desktop keychain. A working VS Code or CLI login alone is not sufficient. Supply a [supported token](https://github.com/github/copilot-sdk/blob/main/docs/auth/authenticate.md) in the monitor's launch environment. For a fine-grained GitHub PAT, use an account with Copilot access and grant **Copilot Requests** permission. Classic PATs are not supported. For a service use its secret environment configuration; for Bash, use the same terminal for these commands and for starting the monitor:

```bash
read -rsp 'Copilot token: ' COPILOT_GITHUB_TOKEN; printf '\n'
export COPILOT_GITHUB_TOKEN
python3 analyze_diff.py --check-copilot-auth
```

The check uses the same isolated client as a review. It checks SDK login and fetches the model catalog, without creating a review, sending any diff or mail, or modifying SQLite. Add `--model MODEL_ID` to check that ID appears in the catalog. Success does not guarantee inference quota. If the check reports **no exported token**, set it in the launch environment; if **a token variable is set but the SDK did not authenticate**, check token type, expiry, permission, and connectivity. If the SDK authenticates but access fails later, check account or organization model policy. Never paste the token or raw credential diagnostics into chat. Cursor-only installations do not need this check.

Stop the existing monitor with **Ctrl+C** before restarting it:

```bash
python3 monitor.py --selected-only --dashboard --mail --provider copilot
```

Omit `--mail` if not needed. Copilot uses the account's default model unless you add `--model MODEL_ID`; availability and quota depend on the account. The startup choice applies to polling and manual submissions; there is no automatic fallback to Cursor. Copilot receives the review instructions and diff text in a session without tools.

**If a Copilot diff exceeds 512 KiB:** by default the monitor makes no request and retains the diff under its usual storage policy. To allow larger reviews, add `--copilot-max-parts 10` to the launch command, restart, refresh the dashboard, and confirm **Re-analyse** on the exact release. This is a per-review request budget, not a byte limit. It applies to automatic reviews too. To opt in only for one saved diff without changing the monitor or updating SQLite, use `python3 analyze_diff.py saved-diff.md --provider copilot --copilot-max-parts 10`.

Reports up to 512 KiB still use one request. Larger reports are split into ordered parts of at most 256 KiB; the tool checks the entire part count against your budget (at most 16) before sending any. A model can have a smaller context limit. Parts are assessed independently, so a connection between parts can be missed. A malicious finding stops the review and the result states its coverage. A failed request makes the review incomplete (`error`); `benign` requires an explicit benign verdict on every part. Other completed reviews are `unknown`.

**Try a NuGet diff now**, without waiting for a release:

```bash
python3 package_diff.py --nuget Serilog 4.1.0 4.2.0 -o serilog-diff.md
```

Open `serilog-diff.md` and search for `Serilog.dll.decompiled.cs` to see changed C#. This command writes a report only: it does not call Cursor, add a dashboard row, or send an alert.

## 2. Choose your libraries

Create your local watchlist without overwriting an existing one:

```bash
test -e etc/watchlist.json || cp etc/watchlist.example.json etc/watchlist.json
```

Edit `etc/watchlist.json` with the package names you want. For example:

```json
{
  "pypi": ["requests"],
  "npm": ["@types/node"],
  "nuget": ["Serilog", "Newtonsoft.Json"]
}
```

Use `[]` for an ecosystem where you have no selections. The monitor reloads file edits within about 10 seconds. You can also add packages from **Selected libraries** in the dashboard. Remove file-managed entries in the file and dashboard-managed entries in the dashboard.

## 3. Start monitoring

```bash
python3 monitor.py --selected-only --dashboard
```

Open <http://127.0.0.1:8765/>. Leave the command running. It polls every five minutes by default and creates `data/monitor.db` automatically.

**An empty Releases page can be normal.** Check **Monitor → Overview** for poll status and **Selected libraries** for your packages. In continuous mode, the first NuGet poll records existing versions; later polls process newly observed versions. To get a stored verdict now, use the dashboard action below.

| What you want to monitor | Command |
|---|---|
| Only selected NuGet packages | `python3 monitor.py --selected-only --no-pypi --no-npm --dashboard` |
| Top 1,000 PyPI and npm packages, plus all your selections | `python3 monitor.py --top 1000 --dashboard` |
| One pass over recent events for your selections, then exit | `python3 monitor.py --selected-only --once` |

These are alternatives to the running monitor. Stop it with **Ctrl+C** before switching modes. NuGet always uses the selected list, never a top-N ranking. `--once` is not a historical backfill and cannot be combined with `--dashboard`.

## 4. Run an analysis now

1. Open **Analysis → Run analysis**. Choose a watched package, or use **Analyse** beside its name under **Monitor → Selected libraries** to prefill the form. If the list is empty, add a package there first.
2. Review the **target version** and **comparison version**. The target defaults to the most recently published downloadable release with a known publication date, including previews and backports. You can pick an older version. PyPI and npm compare in publication order; NuGet compares in NuGet version order. If there is no predecessor, there is nothing to diff.
3. Check the provider shown, then click **Analyse** to submit that exact version. Opening the form, previewing a version or refreshing the page does not call either provider. Submission sends the package diff to the named provider and can generate alerts.
4. Follow the job in **Run analysis**, then open the release for its verdict, analysis, and **Show diff**. It also appears under **Library results** and **Releases**. If a result already exists, view it without a model call, or explicitly confirm **Re-analyse** to replace it. Previously successful notifications for the same verdict are not repeated.

One manual job runs at a time per database, with up to ten more waiting. If full, wait for a slot and try again. Closing the browser does not cancel a run. After an interrupted server run, unfinished jobs are marked interrupted, not silently replayed; submit again when ready. Manual runs do not advance polling checkpoints or NuGet baselines.

**Without continuous polling:** start `python3 dashboard.py --provider copilot` (or omit `--provider` for Cursor) with the same Python environment, provider credentials and database (`--db PATH` if customized). Do not start a second dashboard on the same port.

**Retry a previous result:** Changing providers does not resubmit old jobs. In **Analysis → Run analysis**, select the same package and exact version, confirm **Re-analyse**, and open the result. The release keeps its link and shows the latest review's provider and model. Older results may lack a recorded model ID. An `error` now identifies operational problems such as authentication, quota or a rejected model. A nonempty response with no recognized verdict is `unknown`. Historical `unknown` rows are not rewritten.

To review a saved diff without storing a result or sending alerts: `python3 analyze_diff.py serilog-diff.md --provider copilot --json`.

## 5. Enable e-mail alerts (optional)

```bash
test -e etc/mail.json || cp etc/mail.example.json etc/mail.json
chmod 600 etc/mail.json
```

Edit `etc/mail.json`: replace the example `host`, `from`, and `to` with your own values. For an authenticated relay, set `username` and remove the sample `password` field. Match `security` and `port` to the relay (usually `starttls` on 587 or `ssl` on 465). For a password, use the environment rather than putting it in the file or your shell history:

```bash
read -rs -p 'SMTP password: ' SCM_SMTP_PASSWORD; printf '\n'
export SCM_SMTP_PASSWORD
python3 mailer.py --test
```

The test sends a real message to the configured recipients. In a dashboard started with access to the configured credentials, go to **Settings → Notifications**, enable mail, and save. Mail and Slack switches are saved in SQLite, **not credentials**; both startup modes using the same database read them. New databases start with both off. A process started with `--mail` or `--slack` forces that channel on for that process even if the saved switch is off. For example:

```bash
python3 monitor.py --selected-only --dashboard --mail
```

Malicious verdicts trigger immediate mail. `error` and `unknown` verdicts are batched into a digest (default: 30 minutes); Ctrl+C flushes a pending digest. Benign findings do not trigger mail. Slack is independent.

## 6. Review and retain results

- **Releases:** Filter by ecosystem, verdict, package, or version. Open a row for its diff, provider, model, analysis, error details, and notification history.
- **Library results:** Choose an ecosystem and search for the package, or click **View results** in **Selected libraries**. For example, choose **NuGet / Serilog** to see its recorded versions and verdicts, not those of `Serilog.Sinks.Console`. The most recently detected release comes first. Open a row for analysis and **Show diff**; closing the detail keeps your place in the history. Previously watched packages with results are still searchable. **No releases recorded for this library yet** means there is no result in this database, not that the package is benign.
- **Triage:** A `malicious` verdict is a finding to verify before upgrading. An `error` or `unknown` means there is no usable verdict: inspect the error and diff rather than treating the release as safe. A `benign` verdict is not a guarantee; newly added files are listed by name only.
- **After stopping:** Run `python3 dashboard.py` to browse the saved database without polling registries. If you used `--db PATH` on the monitor, pass the same `--db PATH` to the standalone dashboard.
- **Retention:** Verdict rows remain. By default the monitor drops stored diffs for `benign` and `skipped` releases after 30 days. Start it with `--retain-diffs-days 0` to keep all stored diffs.
- **Remote access:** The dashboard has no login and listens only on loopback. From your own machine, run `ssh -N -L 8765:127.0.0.1:8765 user@monitor-host` (substitute your SSH login), then open <http://127.0.0.1:8765/> locally.

For all flags, run `python3 monitor.py --help`. The [README](README.md) has the full [SMTP settings](README.md#e-mail-alerts), [database details](README.md#results-database), and [limitations](README.md#limitations).
