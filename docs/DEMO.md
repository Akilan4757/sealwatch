# Demo checklist

1. Create a temporary monitored tree and initialize it with a file anchor whose destination is outside the state directory.
2. Run a clean scan and show its exit status and signed log sequence.
3. Add a script under an upload-like directory and widen a file's permissions; scan and inspect findings/risk labels.
4. Render Markdown or HTML and show the limits section.
5. Run verification successfully, then alter a middle log entry and show verification failure.
6. Restore the log, delete newest entries, show local verification's limitation, then show an independent anchor detecting the shortened log.
7. Export a bundle, verify it with its public key, and compare the fingerprint with a separately recorded value.
8. Demonstrate explicit recovery only on a copy of the demo state.

Use only disposable demo data. Do not point the demonstration at a real system directory.
