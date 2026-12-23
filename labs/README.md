# labs.zephryx.in

Static site, no build step, no backend, no cookies. Progress is stored in the visitor's `localStorage`.

| Lab | Path | How it works |
|---|---|---|
| Red L1: SQLi login bypass | `/red/sqli-login-bypass/` | Runs the learner's input against real SQLite (sql.js, WebAssembly) in the tab, then has them detect their own attack |
| Blue L1: alert triage | `/blue/alert-triage/` | Six alerts: pick the deciding log line and the verdict |

## Run and test

```bash
python3 -m http.server 8080 --directory public
```

```bash
node --test
```

Node 22.7 or later is needed for the tests only.

## Deploy (Cloudflare Pages)

1. Create a Pages project from this repository. Root directory `labs`, no build command, output directory `public`.
2. In the project, add the custom domain `labs.zephryx.in`.
3. Check that the response headers match `public/_headers`. Cloudflare Pages and Netlify read that file. GitHub Pages ignores it, so the CSP would be missing there.

## Rules for new labs

- Learner input is rendered as text only (`h()` in `util.js`). Never use `innerHTML`.
- `labs` is same-site with `zephryx.in`. Never set a cookie with `Domain=.zephryx.in` on any subdomain. A lab that has to execute learner JavaScript (XSS) belongs in a sandboxed iframe without `allow-same-origin`, or on a separate domain.
- Add an alert in `public/assets/js/alerts.js`; the test checks that it has one solution and explains every verdict.

## Third party

`public/vendor` holds sql.js 1.17.0 (MIT) and JetBrains Mono from @fontsource 5.3.1 (OFL-1.1), with their licences.
