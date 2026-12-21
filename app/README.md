# zephryx://labs

Installable PWA (vanilla JS, no build step, no dependencies) with interactive red team lessons that show the blue team telemetry each action produces.

- `js/engine.js`: pure lesson engine (tokenizer, scope guard, step validation)
- `lessons/*.js`: lesson data. Each step has a validator that explains *why* a wrong command is wrong, simulated output, and a `blue` block (logs, detection logic, remediation)
- `sw.js`: cache-first app shell. Bump `VERSION` when shell files change

```
cd app
npm test        # node --test, no install needed
npm run serve   # http://localhost:8080
```

Log lines are illustrative of real formats (Zeek conn.log, Apache access.log), not captures.
