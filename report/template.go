package report

// htmlTmpl is a self-contained (no external assets) dark-theme report.
const htmlTmpl = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ATLAS — {{.Doc.Target}}</title>
<style>
  :root{
    --bg:#0d1117; --panel:#161b22; --border:#30363d; --fg:#e6edf3; --muted:#8b949e;
    --confirmed:#3fb950; --firm:#d29922; --tentative:#6e7681; --accent:#58a6ff;
  }
  *{box-sizing:border-box}
  body{margin:0;background:var(--bg);color:var(--fg);
    font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
  .wrap{max-width:1000px;margin:0 auto;padding:32px 20px}
  header{border-bottom:1px solid var(--border);padding-bottom:20px;margin-bottom:8px}
  h1{margin:0;font-size:28px;letter-spacing:2px}
  h1 .dot{color:var(--accent)}
  .sub{color:var(--muted);margin:4px 0 0}
  .sub strong{color:var(--fg)}
  .meta{color:var(--muted);font-size:13px;margin:6px 0 12px}
  .chips{display:flex;gap:8px;flex-wrap:wrap}
  .chip{font-size:12px;padding:3px 10px;border-radius:20px;border:1px solid var(--border);color:var(--muted)}
  .chip.confirmed{color:var(--confirmed);border-color:var(--confirmed)}
  .chip.firm{color:var(--firm);border-color:var(--firm)}
  .chip.tentative{color:var(--tentative);border-color:var(--tentative)}
  section{margin-top:28px}
  h2{font-size:16px;margin:0 0 10px;display:flex;align-items:center;gap:8px}
  h2 .count{font-size:12px;color:var(--muted);background:var(--panel);
    border:1px solid var(--border);border-radius:20px;padding:1px 9px}
  .tablewrap{overflow-x:auto;border:1px solid var(--border);border-radius:8px}
  table{width:100%;border-collapse:collapse;background:var(--panel)}
  th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--border);vertical-align:top}
  th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.5px}
  tr:last-child td{border-bottom:none}
  .val{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;word-break:break-all}
  .attrs{margin-top:4px}
  .attrs span{display:inline-block;font-size:11px;color:var(--muted);
    background:var(--bg);border:1px solid var(--border);border-radius:4px;padding:1px 6px;margin:2px 4px 0 0}
  .badge{font-size:11px;padding:2px 8px;border-radius:4px;text-transform:uppercase;letter-spacing:.5px;font-weight:600}
  .badge.confirmed{color:#0d1117;background:var(--confirmed)}
  .badge.firm{color:#0d1117;background:var(--firm)}
  .badge.tentative{color:var(--fg);background:var(--tentative)}
  .src{color:var(--muted);font-size:12px}
  .rel{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:11px;color:var(--accent);
    border:1px solid var(--accent);border-radius:4px;padding:1px 6px;white-space:nowrap}
  .ep{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;word-break:break-all}
  .advisor{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:16px 18px}
  .advisor .summary{margin:0 0 4px;color:var(--fg)}
  .advisor .note{color:var(--muted);font-size:12px;margin:10px 0 0}
  .cluster{margin-top:14px}
  .cluster h3{margin:0 0 2px;font-size:14px}
  .cluster .purpose{color:var(--muted);font-size:13px;margin:0 0 6px}
  .cluster .eps span{display:inline-block;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;
    font-size:12px;color:var(--fg);background:var(--bg);border:1px solid var(--border);
    border-radius:4px;padding:1px 6px;margin:2px 4px 0 0;word-break:break-all}
  footer{margin-top:36px;padding-top:16px;border-top:1px solid var(--border);
    color:var(--muted);font-size:12px;text-align:center}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>ATL<span class="dot">A</span>S</h1>
    <p class="sub">Attack-surface map · <strong>{{.Doc.Target}}</strong> · non-offensive</p>
    <p class="meta">{{.Doc.GeneratedAt.Format "2006-01-02 15:04 UTC"}} · {{.Doc.Summary.TotalFacts}} distinct facts</p>
    <div class="chips">
      {{if .Doc.Summary.ByConfidence.confirmed}}<span class="chip confirmed">{{.Doc.Summary.ByConfidence.confirmed}} confirmed</span>{{end}}
      {{if .Doc.Summary.ByConfidence.firm}}<span class="chip firm">{{.Doc.Summary.ByConfidence.firm}} firm</span>{{end}}
      {{if .Doc.Summary.ByConfidence.tentative}}<span class="chip tentative">{{.Doc.Summary.ByConfidence.tentative}} tentative</span>{{end}}
    </div>
  </header>

  {{if .Doc.Analysis}}
  <section>
    <h2>Executive Summary {{if .Doc.Analysis.Model}}<span class="count">advisor · {{.Doc.Analysis.Model}}</span>{{end}}</h2>
    <div class="advisor">
      <p class="summary">{{.Doc.Analysis.Summary}}</p>
      {{range .Doc.Analysis.Clusters}}
      <div class="cluster">
        <h3>{{.Name}}</h3>
        {{if .Purpose}}<p class="purpose">{{.Purpose}}</p>{{end}}
        <div class="eps">{{range .Endpoints}}<span>{{.}}</span>{{end}}</div>
      </div>
      {{end}}
      <p class="note">LLM-advisory: the model grouped and described already-observed facts under a JSON schema. It never acted on the target and sent it no traffic.</p>
    </div>
  </section>
  {{end}}

  {{if .Graph.Edges}}
  <section>
    <h2>Surface Graph <span class="count">{{.Graph.Nodes}} nodes · {{len .Graph.Edges}} edges</span></h2>
    <div class="tablewrap">
    <table>
      <thead><tr><th>From</th><th>Relation</th><th>To</th></tr></thead>
      <tbody>
      {{range .Graph.Edges}}
        <tr>
          <td class="ep">{{.From}}</td>
          <td><span class="rel">{{.Rel}}</span></td>
          <td class="ep">{{.To}}</td>
        </tr>
      {{end}}
      </tbody>
    </table>
    </div>
  </section>
  {{end}}

  {{range .Groups}}
  <section>
    <h2>{{.Label}} <span class="count">{{len .Facts}}</span></h2>
    <div class="tablewrap">
    <table>
      <thead><tr><th>Value</th><th>Confidence</th><th>Obs</th><th>Source</th></tr></thead>
      <tbody>
      {{range .Facts}}
        <tr>
          <td class="val">{{.Value}}
            {{if .Attrs}}<div class="attrs">{{range $k, $v := .Attrs}}<span>{{$k}}={{$v}}</span>{{end}}</div>{{end}}
          </td>
          <td><span class="badge {{confClass .Confidence}}">{{.Confidence}}</span></td>
          <td>{{.Observations}}</td>
          <td class="src">{{.Source}}</td>
        </tr>
      {{end}}
      </tbody>
    </table>
    </div>
  </section>
  {{end}}

  <footer>Generated by ATLAS · discovery-only — no exploit payloads were sent to the target.</footer>
</div>
</body>
</html>
`
