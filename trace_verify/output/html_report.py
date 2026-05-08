from __future__ import annotations

from datetime import datetime, timezone
from string import Template
from typing import Optional

_HTML_TEMPLATE = Template("""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>trace-verify Incident Report</title>
<style>
* { margin: 0; padding: 0; box-sizing: border-box; }
body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0f172a; color: #e2e8f0; padding: 2rem; }
.container { max-width: 1000px; margin: 0 auto; }
h1 { color: #38bdf8; font-size: 1.5rem; margin-bottom: 0.5rem; }
h2 { color: #94a3b8; font-size: 1rem; font-weight: 400; margin-bottom: 2rem; }
.meta { display: grid; grid-template-columns: 1fr 1fr; gap: 1rem; margin-bottom: 2rem; }
.meta-item { background: #1e293b; padding: 1rem; border-radius: 8px; }
.meta-label { color: #64748b; font-size: 0.75rem; text-transform: uppercase; }
.meta-value { color: #e2e8f0; font-size: 1.1rem; margin-top: 0.25rem; }
.finding { background: #1e293b; border-radius: 8px; margin-bottom: 1rem; overflow: hidden; }
.finding-header { display: flex; justify-content: space-between; align-items: center; padding: 1rem; cursor: pointer; border: none; width: 100%; background: none; color: #e2e8f0; font-size: 1rem; text-align: left; }
.finding-header:hover { background: #334155; }
.finding-badge { display: inline-block; padding: 0.2rem 0.6rem; border-radius: 4px; font-size: 0.75rem; font-weight: 600; }
.badge-high { background: #dc2626; color: #fff; }
.badge-medium { background: #d97706; color: #fff; }
.badge-low { background: #2563eb; color: #fff; }
.finding-body { padding: 0 1rem 1rem; }
.finding-detail { margin-bottom: 0.75rem; }
.detail-label { color: #64748b; font-size: 0.75rem; text-transform: uppercase; margin-bottom: 0.25rem; }
.detail-value { color: #cbd5e1; font-size: 0.9rem; white-space: pre-wrap; word-break: break-all; }
.evidence-block { background: #0f172a; border-radius: 4px; padding: 0.75rem; font-family: 'Courier New', monospace; font-size: 0.8rem; max-height: 300px; overflow-y: auto; }
.evidence-line { color: #94a3b8; padding: 1px 0; }
.evidence-line:hover { background: #1e293b; }
.timeline { margin-bottom: 2rem; }
.timeline-item { display: flex; gap: 1rem; padding: 0.5rem 0; border-bottom: 1px solid #1e293b; }
.timeline-time { color: #64748b; min-width: 140px; }
.timeline-event { color: #cbd5e1; }
.tags { display: flex; gap: 0.4rem; flex-wrap: wrap; margin-top: 0.5rem; }
.tag { background: #334155; color: #94a3b8; padding: 0.15rem 0.5rem; border-radius: 3px; font-size: 0.75rem; }
.summary-box { background: #1e293b; border-radius: 8px; padding: 1.5rem; margin-bottom: 2rem; }
.summary-stats { display: grid; grid-template-columns: repeat(4, 1fr); gap: 1rem; margin-top: 1rem; }
.stat-item { text-align: center; }
.stat-number { font-size: 2rem; font-weight: 700; }
.stat-label { color: #64748b; font-size: 0.75rem; text-transform: uppercase; }
.stat-red { color: #ef4444; }
.stat-yellow { color: #f59e0b; }
.stat-blue { color: #3b82f6; }
.ai-note { background: #2e1065; border-radius: 8px; padding: 1rem; margin-bottom: 1rem; font-size: 0.85rem; color: #a78bfa; }
</style>
</head>
<body>
<div class="container">

<h1>Incident Report</h1>
<h2>trace-verify investigation summary</h2>

<div class="meta">
<div class="meta-item"><div class="meta-label">Trigger</div><div class="meta-value">$trigger</div></div>
<div class="meta-item"><div class="meta-label">Investigation ID</div><div class="meta-value">$inv_id</div></div>
<div class="meta-item"><div class="meta-label">Events Processed</div><div class="meta-value">$event_count</div></div>
<div class="meta-item"><div class="meta-label">Generated</div><div class="meta-value">$generated_at</div></div>
</div>

<div class="summary-box">
<h2 style="margin-bottom:0">Findings Summary</h2>
<div class="summary-stats">
<div class="stat-item"><div class="stat-number stat-red">$high_count</div><div class="stat-label">High</div></div>
<div class="stat-item"><div class="stat-number stat-yellow">$medium_count</div><div class="stat-label">Medium</div></div>
<div class="stat-item"><div class="stat-number stat-blue">$low_count</div><div class="stat-label">Low</div></div>
<div class="stat-item"><div class="stat-number" style="color:#94a3b8">$total_findings</div><div class="stat-label">Total</div></div>
</div>
</div>

$findings_html

</div>
<script>
document.querySelectorAll('.finding-header').forEach(btn => {
btn.addEventListener('click', () => {
const body = btn.nextElementSibling;
body.style.display = body.style.display === 'none' ? 'block' : 'none';
});
});
</script>
</body>
</html>""")


def generate_html_report(
    trigger: str,
    inv_id: str,
    event_count: int,
    results: list,
    generated_at: Optional[str] = None,
) -> str:
    if not generated_at:
        generated_at = datetime.now(timezone.utc).isoformat()

    high_count = sum(1 for r in results if r.confidence == "high")
    medium_count = sum(1 for r in results if r.confidence == "medium")
    low_count = sum(1 for r in results if r.confidence == "low")
    total_findings = len(results)

    findings_html = ""
    for i, r in enumerate(results, 1):
        badge_class = f"badge-{r.confidence}"
        findings_html += f"""
<div class="finding">
<button class="finding-header" onclick="this.nextElementSibling.style.display=this.nextElementSibling.style.display==='none'?'block':'none'">
<span><span class="finding-badge {badge_class}">{r.confidence.upper()}</span> {r.rule_name}</span>
<span style="color:#64748b">{len(r.events)} events</span>
</button>
<div class="finding-body">"""

        if r.ai_summary:
            findings_html += f'<div class="ai-note">AI Enrichment: {r.ai_summary}</div>'

        findings_html += f"""
<div class="finding-detail"><div class="detail-label">Description</div><div class="detail-value">{r.summary}</div></div>"""

        if r.mitre_id:
            findings_html += f'<div class="finding-detail"><div class="detail-label">MITRE ATT&CK</div><div class="detail-value">{r.mitre_id}</div></div>'

        if r.timeline_start:
            findings_html += f'<div class="finding-detail"><div class="detail-label">Time Range</div><div class="detail-value">{r.timeline_start} to {r.timeline_end or "ongoing"}</div></div>'

        if r.tags:
            tags_html = "".join(f'<span class="tag">{t}</span>' for t in r.tags)
            findings_html += f'<div class="finding-detail"><div class="detail-label">Tags</div><div class="tags">{tags_html}</div></div>'

        if r.raw_evidence:
            evidence_lines = "".join(
                f'<div class="evidence-line">{line[:200]}</div>'
                for line in r.raw_evidence[:50]
            )
            extra = ""
            if len(r.raw_evidence) > 50:
                extra = f'<div class="evidence-line" style="color:#64748b">... and {len(r.raw_evidence) - 50} more lines</div>'
            findings_html += f"""
<div class="finding-detail"><div class="detail-label">Raw Evidence ({len(r.raw_evidence)} lines)</div>
<div class="evidence-block">{evidence_lines}{extra}</div></div>"""

        findings_html += "</div></div>"

    return _HTML_TEMPLATE.substitute(
        trigger=trigger,
        inv_id=inv_id,
        event_count=event_count,
        generated_at=generated_at,
        high_count=high_count,
        medium_count=medium_count,
        low_count=low_count,
        total_findings=total_findings,
        findings_html=findings_html,
    )
