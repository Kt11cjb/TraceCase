"""Standalone HTML. Evidence strings appear only as escaped text, never as code."""
from html import escape
from string import Template


def e(s):
    return escape(str(s))


def report_row(item, dup):
    key = item["id"]
    badges, classes = [], []
    def tag(label, name):
        badges.append(f'<span class="tag {name}">{label}</span>')
        classes.append(name)
    state = item["suffix_check"]
    if state == "mismatch":
        tag("Suffix mismatch", "warn")
    if key in dup:
        tag("Duplicate", "dup")
    if item["hits"]:
        tag(str(sum(h["count"] for h in item["hits"])) + " hits", "hit")
    if item["recovered"]:
        tag("PNG recovered", "png")
    if item["rejected"] or item["skipped_candidates"]:
        tag("Check candidates", "warn")
    if not badges:
        badges.append("—")
    detail = [
        f'<b>SHA-256</b> <code>{item["sha256"]}</code>',
        f'<b>First 32 bytes</b> <code>{item["header_hex"] or "empty"}</code>',
        f'<b>Copy</b> {item["copy"]} &nbsp; / &nbsp; Suffix check: {state}',
    ]
    if key in dup:
        detail.append("<b>Same digest</b> " + ", ".join(dup[key]))
    for h in item["hits"]:
        detail.append(f'<b>{e(h["term"])}</b> {h["count"]} matches at byte offsets '
                      + ", ".join(map(str, h["offsets"]))
                      + (" (first 50 shown)" if h["count"] > 50 else ""))
    for c in item["recovered"]:
        detail.append(f'<b>Carved PNG</b> {c["file"]} from byte {c["offset"]}, {c["size"]} bytes'
                      f'<br><code>{c["sha256"]}</code>')
    for r in item["rejected"]:
        detail.append(f'<b>Rejected PNG</b> byte {r["offset"]} / {e(r["reason"])}')
    if item["skipped_candidates"]:
        detail.append(f'Candidate limit reached. Skipped {item["skipped_candidates"]}.')
    return f'''<tbody class="{" ".join(classes)}">
    <tr><td>{key}</td><td><button aria-expanded="false">{e(item["path"])}</button></td>
    <td>{item["kind"]}</td><td class="num">{item["size"]:,}</td>
    <td>{item["modified_utc"][:19].replace("T"," ")}</td>
    <td>{" ".join(badges)}</td></tr>
    <tr class="detail" hidden><td colspan="6">{"<br>".join(detail)}</td></tr></tbody>'''


def render(data, timeline):
    dup = {i: [x for x in g if x != i] for g in data["duplicate_groups"] for i in g}
    items = data["entries"]
    skips = "".join(f'<li>{e(s["path"])} / {e(s["reason"])}</li>' for s in data["skipped"])
    rows = "".join(report_row(i, dup) for i in timeline)
    return PAGE.substitute(case=e(data["case_id"]), name=e(data["examiner"]),
        source=e(data["source_label"]), opened=data["events"][0]["time"], n=len(items),
        size=f'{data["total_bytes"]:,}', dups=len(data["duplicate_groups"]),
        mismatches=sum(i["suffix_check"] == "mismatch" for i in items),
        hits=sum(h["count"] for i in items for h in i["hits"]),
        carved=sum(len(i["recovered"]) for i in items), rows=rows,
        skipped=f"<h3>Skipped entries</h3><ul>{skips}</ul>" if skips else "",
        terms=", ".join(map(e, data["terms"])) or "None")


PAGE = Template("""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>TraceCase | $case</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f5f7f8;color:#152d3c;font:15px/1.55 'Segoe UI',Arial,sans-serif}
header{color:white;background:#102d3d;border-bottom:4px solid #23ad9e}main,header>div{max-width:1300px;margin:auto;padding:28px 4%}
.brand,th,small{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:1.35px}
.brand{color:#6de2cb}h1{font-size:34px;margin:10px 0 0;letter-spacing:-1px;overflow-wrap:anywhere}header p{color:#d2e2ea;margin:4px 0}
.stats,.tools{display:flex;gap:14px;flex-wrap:wrap;align-items:center}.stats{justify-content:space-between;border-bottom:1px solid #bbcbd3;padding-bottom:22px}
.stats b{display:block;font-size:26px;line-height:1.4}small,footer,th{color:#506678}h2{font-size:22px;margin:22px auto 0 0}
.tools{margin:14px 0}.tools span{margin-left:auto;color:#506678}input,select{border:1px solid #b5c6cf;border-radius:4px;padding:10px;background:white;font:inherit;color:inherit}
input{width:min(320px,100%)}.scroll{overflow:auto}table{border-collapse:collapse;text-align:left;width:100%;min-width:900px;background:white;font-variant-numeric:tabular-nums}
th,td{padding:13px 12px;border-bottom:1px solid #dce4e9}th{background:#e4ecef}
td:nth-child(5){white-space:nowrap;font-size:13px}td:first-child,code{font:13px Consolas,monospace}
.num{text-align:right}button{border:0;background:none;color:#006d66;text-align:left;padding:0;font:600 14px 'Segoe UI',sans-serif;cursor:pointer;overflow-wrap:anywhere;max-width:290px}
button:hover{text-decoration:underline}button:before{content:'+ ';color:#008479}button[aria-expanded=true]:before{content:'− '}
.tag{padding:3px 7px;border-radius:4px;font-size:12px;font-weight:600;display:inline-block;margin:2px 0}
.dup{--bg:#e8ecf5;--fg:#374c81}.warn{--bg:#fcead9;--fg:#904312}.hit,.png{--bg:#d9f3ed;--fg:#116055}
span.tag{background:var(--bg);color:var(--fg)}.detail td{background:#eff5f5;overflow-wrap:anywhere;padding:18px 24px;font:14px/1.85 'Segoe UI',sans-serif}
code{color:#244e62}footer{font-size:13px;margin:18px 0}a{color:#066d67}p{overflow-wrap:anywhere}
@media print{.tools{display:none}table{min-width:0}body,td,th,button,td:nth-child(5){font-size:9pt}td,th{padding:5px}header,header p,.brand{color:black}}
</style></head><body>
<header><div><div class="brand">TraceCase &nbsp; / &nbsp; Evidence review</div>
<h1>$case</h1><p>$source &nbsp; · &nbsp; Examiner $name &nbsp; · &nbsp; Opened $opened</p></div></header>
<main><div class="stats"><div><small>Files</small><b>$n</b></div><div><small>Logical bytes</small><b>$size</b></div>
<div><small>Duplicate groups</small><b>$dups</b></div><div><small>Suffix mismatches</small><b>$mismatches</b></div>
<div><small>Keyword hits</small><b>$hits</b></div><div><small>Recovered PNGs</small><b>$carved</b></div></div>
<h2>Modification timeline</h2>
<div class="tools"><input type="search" aria-label="Search report" placeholder="Find a path, hash, term or ID">
<select aria-label="Filter findings"><option value="">All findings</option><option value="dup">Duplicate</option>
<option value="warn">Needs review</option><option value="hit">Keyword hit</option><option value="png">Recovered PNG</option></select>
<span id="count" aria-live="polite">$n of $n files</span></div>
<div class="scroll"><table><thead><tr><th>ID</th><th>Source path</th><th>Header</th><th class="num">Bytes</th><th>Modified (UTC)</th><th>Findings</th></tr></thead>
$rows</table></div>$skipped
<footer><p>Select a path for hashes, raw header bytes and zero-based offsets. Times are displayed to the second. Search terms (exact UTF-8) &nbsp; $terms</p>
<p>Header matches are preliminary. Recovered PNG candidates passed structural checks only. A modification time cannot identify an actor.</p>
<p><a href="case.json">Full case record</a> &nbsp; / &nbsp; <a href="timeline.csv">Timeline CSV</a> &nbsp; / &nbsp; <a href="manifest.json">Checksum manifest</a></p></footer></main>
<script>
const rows = [...document.querySelectorAll("tbody")], query = document.querySelector("input"), choice = document.querySelector("select");
function filter(){
 let n = 0;
 for(const r of rows){
   r.hidden = (choice.value !== "" && !r.classList.contains(choice.value)) ||
              !r.textContent.toLowerCase().includes(query.value.trim().toLowerCase());
   if(!r.hidden) n++;
 }
 document.getElementById("count").textContent = n + " of " + rows.length + " files";
}
query.oninput=choice.onchange=filter;
for(const r of rows){
 const b = r.querySelector("button"), d = r.querySelector(".detail");
 b.onclick = () => { d.hidden = !d.hidden; b.setAttribute("aria-expanded",String(!d.hidden)); };
}
</script></body></html>""")
