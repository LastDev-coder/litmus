"""The litmus web UI: a single self-contained HTML page.

Kept as its own module so ``server.py`` stays focused on HTTP concerns. The
page is deliberately self-contained (inline CSS/JS, no external fetches) to
satisfy its strict Content-Security-Policy and the project's local-only
stance: nothing the browser renders is loaded off the machine.
"""

from __future__ import annotations

from .transform import PROFILES

__all__ = ["INDEX_HTML"]

# User-facing names for the cleaning levels. The wire value stays the profile
# id; only the label is friendly.
_PROFILE_LABELS = {
    "minimal": "Minimal — invisible characters only",
    "standard": "Standard (recommended)",
    "tidy": "Tidy — also neaten spacing",
    "code": "Code-aware — also remove unused Python imports",
}
_PROFILE_OPTIONS = "".join(
    f'<option value="{p}"{" selected" if p == "standard" else ""}>'
    f"{_PROFILE_LABELS.get(p, p.title())}</option>"
    for p in PROFILES
)

# The web UI. Deliberately self-contained (inline CSS/JS, no external fetches)
# so it satisfies the page's strict CSP and the project's local-only stance.
# Look: a quiet file-inspection instrument on cool lab paper. The one bold
# element is the litmus strip: the logo mark, and the reading strip at the top
# of every result (blue no issues, amber warning, red critical), whose active
# segment "develops" into its colour once. All result copy is written for non-technical
# readers; raw identifiers stay available in small print.
INDEX_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark">
<title>litmus: file inspection</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 28'%3E%3Crect x='1' y='1' width='14' height='26' rx='3.5' fill='%23fff' stroke='%2316213E' stroke-width='1.5'/%3E%3Cpath d='M1.75 15h12.5v8.5a2.75 2.75 0 0 1-2.75 2.75h-7a2.75 2.75 0 0 1-2.75-2.75z' fill='%233B4CC0'/%3E%3C/svg%3E">
<style>
:root{
  color-scheme:light;
  --paper:#F5F7FA; --sheet:#FFFFFF; --ink:#16213E; --graphite:#5A6478;
  --rule:#DCE1EA; --rule-2:#C3CAD7; --wash:#EEF1F5; --strip:#E3E7EE;
  --blue:#3B4CC0; --blue-hover:#3141A8; --blue-ink:#3B4CC0; --blue-soft:#EEF0FB; --blue-line:#CDD3F2; --on-blue:#FFFFFF;
  --pale-ok:#E2E6F9; --pale-ok-line:#BCC5EE; --pale-warn:#F7E9CF; --pale-warn-line:#E2C893;
  --pale-crit:#F7DFE1; --pale-crit-line:#E7B6BC;
  --red:#C8323F; --on-red:#FFFFFF; --red-ink:#A12631; --red-soft:#FBEDEE; --red-line:#EEC5C9;
  --amber:#B97A12; --amber-ink:#8A5A08; --amber-soft:#FBF3E4; --amber-line:#EBD5AE;
  --shadow:0 1px 2px rgba(22,33,62,.05),0 12px 32px -20px rgba(22,33,62,.28);
  --display:"Avenir Next","Avenir","Segoe UI Variable Display","Segoe UI",system-ui,sans-serif;
  --body:-apple-system,BlinkMacSystemFont,"Segoe UI Variable Text","Segoe UI",Roboto,system-ui,sans-serif;
  --mono:ui-monospace,SFMono-Regular,"SF Mono",Menlo,Consolas,"Liberation Mono",monospace;
}
@media (prefers-color-scheme:dark){:root{
  color-scheme:dark;
  --paper:#0E1629; --sheet:#141E35; --ink:#E6EAF2; --graphite:#A3ADC2;
  --rule:#26324D; --rule-2:#36456A; --wash:#1B2642; --strip:#2A3656;
  --blue:#8D9BF5; --blue-hover:#A7B2F8; --blue-ink:#A9B4F8; --blue-soft:#1D2752; --blue-line:#34407A; --on-blue:#0E1629;
  --pale-ok:#1E2850; --pale-ok-line:#3A4785; --pale-warn:#2B2619; --pale-warn-line:#5E4C26;
  --pale-crit:#2E1B29; --pale-crit-line:#61303F;
  --red:#F27C87; --on-red:#1A0E14; --red-ink:#F59AA3; --red-soft:#2C1A2A; --red-line:#5B2A3A;
  --amber:#E3A94B; --amber-ink:#EDBE6E; --amber-soft:#29241B; --amber-line:#5A4825;
  --shadow:0 1px 2px rgba(0,0,0,.25),0 14px 34px -20px rgba(0,0,0,.7);
}}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--paper);color:var(--ink);font:15px/1.55 var(--body);
  -webkit-font-smoothing:antialiased}
::selection{background:var(--blue-soft);color:var(--ink)}
:focus-visible{outline:2px solid var(--blue);outline-offset:2px}
button,select,input,textarea{font:inherit;color:inherit}
.hidden{display:none!important}

/* ---- top bar ---- */
.topbar{background:var(--sheet);border-bottom:1px solid var(--rule)}
.bar{max-width:1008px;margin:0 auto;padding:0 24px;height:60px;display:flex;align-items:center;gap:14px}
.brand{display:flex;align-items:center;gap:10px;font-family:var(--display);font-weight:700;
  font-size:21px;letter-spacing:-.025em;color:var(--ink);line-height:1}
.mark{flex:0 0 auto;display:block}
.mark .m-paper{fill:var(--sheet);stroke:var(--ink);stroke-width:1.5}
.mark .m-dev{fill:var(--blue)}
.brand .mark{width:13px;height:23px}
.area{padding-left:14px;border-left:1px solid var(--rule);color:var(--graphite);
  font-family:var(--display);font-weight:500;font-size:15px;line-height:22px}
.local{margin-left:auto;display:flex;align-items:center;gap:8px;font-size:13px;color:var(--graphite);white-space:nowrap}
.local i{width:8px;height:8px;border-radius:999px;background:var(--blue)}

/* ---- page ---- */
main{max-width:1008px;margin:0 auto;padding:40px 24px 24px}
h1{font-family:var(--display);font-weight:600;font-size:30px;line-height:1.2;letter-spacing:-.015em;margin:0 0 8px}
.lead{margin:0 0 24px;color:var(--graphite);font-size:17px;line-height:1.5;max-width:60ch}
.sheet{background:var(--sheet);border:1px solid var(--rule);border-radius:12px;box-shadow:var(--shadow)}

/* ---- inspection panel ---- */
.inspect{padding:20px 24px 24px}
.seg{display:inline-flex;gap:2px;padding:3px;background:var(--wash);border:1px solid var(--rule);border-radius:8px}
.seg button,.seg label{position:relative;font-size:14px;font-weight:500;line-height:20px;color:var(--graphite);
  background:transparent;border:0;border-radius:6px;padding:6px 14px;cursor:pointer;user-select:none}
.seg button:hover,.seg label:hover{color:var(--ink)}
.seg button[aria-selected="true"],.seg label:has(input:checked){background:var(--sheet);color:var(--ink);
  font-weight:600;box-shadow:0 0 0 1px var(--rule-2)}
.seg input{position:absolute;opacity:0;width:1px;height:1px;margin:0;pointer-events:none}
.seg label:has(input:focus-visible){outline:2px solid var(--blue);outline-offset:1px}

#drop{margin-top:16px;display:flex;gap:18px;align-items:center;padding:26px 24px;cursor:pointer;
  background:var(--paper);border:1.5px dashed var(--rule-2);border-radius:8px;
  transition:border-color .15s,background-color .15s}
#drop:hover{border-color:var(--blue)}
#drop:focus-visible{outline-offset:3px}
#drop .mark{width:22px;height:40px}
#drop .mark .m-dev{fill:var(--strip);transition:fill .3s}
#drop:hover .mark .m-dev,.scanner.over #drop .mark .m-dev{fill:var(--blue)}
.scanner.over #drop{border-color:var(--blue);background:var(--blue-soft)}
.dz-big{display:block;font-family:var(--display);font-size:17px;font-weight:600;color:var(--ink)}
.dz-big u{color:var(--blue-ink);text-decoration-thickness:1px;text-underline-offset:3px}
.dz-hint{display:block;margin-top:4px;font-size:13px;line-height:1.5;color:var(--graphite);max-width:72ch}
#chosen{margin:12px 0 0;font-size:14px;color:var(--ink);overflow-wrap:anywhere}
#chosen:empty{display:none}
#paste{display:block;width:100%;margin-top:16px;min-height:168px;resize:vertical;padding:14px 16px;
  font-family:var(--mono);font-size:13.5px;line-height:1.6;color:var(--ink);background:var(--paper);
  border:1px solid var(--rule-2);border-radius:8px}
#paste:focus-visible{outline-offset:1px}
#paste::placeholder{color:var(--graphite);font-family:var(--body);font-size:14px}

.controls{margin-top:20px;padding-top:20px;border-top:1px solid var(--rule);display:flex;flex-wrap:wrap;
  align-items:flex-end;gap:16px 28px}
.field{display:flex;flex-direction:column;gap:6px;font-size:13px;color:var(--graphite)}
.field select{font-size:14px;color:var(--ink);background:var(--sheet);border:1px solid var(--rule-2);
  border-radius:8px;padding:0 10px;height:36px;width:290px;max-width:100%}
.check{display:flex;align-items:center;gap:8px;font-size:14px;color:var(--ink);height:38px;cursor:pointer}
.check input{width:16px;height:16px;margin:0;accent-color:var(--blue)}
.check small{color:var(--graphite);font-size:13px}

.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;height:38px;padding:0 16px;
  font-size:14px;font-weight:600;line-height:1;white-space:nowrap;text-decoration:none;cursor:pointer;
  color:var(--ink);background:var(--sheet);border:1px solid var(--rule-2);border-radius:8px;
  transition:background-color .12s,border-color .12s,color .12s}
.btn:hover{border-color:var(--graphite)}
.btn svg{width:16px;height:16px;flex:0 0 auto}
.btn.primary{color:var(--on-blue);background:var(--blue);border-color:var(--blue)}
.btn.primary:hover{background:var(--blue-hover);border-color:var(--blue-hover)}
.btn.quiet{background:transparent;border-color:transparent;color:var(--graphite)}
.btn.quiet:hover{background:var(--wash);color:var(--ink)}
.btn.small{height:32px;padding:0 12px;font-size:13px}
.btn:disabled{cursor:not-allowed;color:var(--graphite);background:var(--wash);border-color:var(--rule)}
#run{margin-left:auto;height:40px;padding:0 22px;font-size:15px}

/* ---- results: one report sheet ---- */
#out{margin-top:24px}
#out:empty{display:none}
.report{overflow:hidden}
/* the reading strip: a three-segment test strip; the active segment "develops" once */
.strip{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:4px;padding:22px 24px 0}
.sg{display:flex;flex-direction:column;align-items:stretch;min-width:0}
.sg-bar{display:block;height:18px;border:1px solid var(--line);border-radius:2px;background:var(--pale)}
.sg.ok{--c:var(--blue);--pale:var(--pale-ok);--line:var(--pale-ok-line)}
.sg.warn{--c:var(--amber);--pale:var(--pale-warn);--line:var(--pale-warn-line)}
.sg.crit{--c:var(--red);--pale:var(--pale-crit);--line:var(--pale-crit-line)}
.sg.on .sg-bar{border-color:var(--c);
  background:linear-gradient(90deg,var(--c) 0 42%,var(--pale) 58% 100%);
  background-size:250% 100%;background-position:100% 0;
  animation:develop .75s cubic-bezier(.35,.6,.2,1) .06s forwards}
@keyframes develop{to{background-position:0 0}}
.sg-label{position:relative;display:block;padding-top:9px;text-align:center;font-size:12.5px;
  line-height:18px;color:var(--graphite)}
.sg.on .sg-label{font-size:13px;font-weight:700;color:var(--ink)}
.sg.on .sg-label::before{content:"";position:absolute;top:2px;left:50%;margin-left:-5px;
  border:5px solid transparent;border-top:0;border-bottom-color:var(--ink)}
/* while a file is read, one light band sweeps across the strip, left to right */
.strip.scanning .sg-bar{background:linear-gradient(90deg,var(--pale) 0 35%,var(--c) 50%,var(--pale) 65% 100%);
  background-size:300% 100%;background-position:100% 0;animation:scan 1.2s cubic-bezier(.45,0,.55,1) infinite}
.strip.scanning .sg.warn .sg-bar{animation-delay:.2s}
.strip.scanning .sg.crit .sg-bar{animation-delay:.4s}
@keyframes scan{0%{background-position:100% 0}60%,100%{background-position:0 0}}
.working{margin:0;padding:24px;color:var(--graphite);font-size:15px}

.verdict{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,300px);gap:20px 40px;padding:22px 24px 22px}
.verdict h2{margin:0 0 6px;font-family:var(--display);font-weight:600;font-size:22px;line-height:1.25;letter-spacing:-.01em}
.verdict h2:focus{outline:none}
.vlead{margin:0;color:var(--graphite);max-width:60ch}
.vlead b{color:var(--ink);font-weight:600}
.vmeta{margin:0;display:grid;grid-template-columns:auto minmax(0,1fr);gap:4px 16px;align-self:start;
  font-size:13px;padding-left:20px;border-left:1px solid var(--rule)}
.vmeta div{display:contents}
.vmeta dt{color:var(--graphite)}
.vmeta dd{margin:0;color:var(--ink);overflow-wrap:anywhere}
.vmeta .fname{font-weight:600}
.mono,.vmeta .mono{font-family:var(--mono);font-size:12.5px}
.cta{display:flex;flex-wrap:wrap;gap:10px 16px;align-items:center;padding:0 24px 22px}
.ctanote{font-size:13px;color:var(--graphite)}
.errmsg{margin:0 24px 22px;padding:10px 12px;font-family:var(--mono);font-size:13px;color:var(--ink);
  background:var(--paper);border:1px solid var(--rule);border-radius:8px;overflow-wrap:anywhere}
details.tech{padding:0 24px 20px;font-size:13px;color:var(--graphite)}
details.tech summary{cursor:pointer;width:max-content;max-width:100%}
details.tech p{margin:8px 0 0;padding:10px 12px;font-family:var(--mono);font-size:12.5px;color:var(--ink);
  background:var(--paper);border:1px solid var(--rule);border-radius:8px;overflow-wrap:anywhere}

.part{padding:20px 24px;border-top:1px solid var(--rule)}
.part h3{margin:0;display:flex;align-items:center;gap:8px;font-family:var(--display);font-size:17px;
  font-weight:600;line-height:1.3}
.count{font-family:var(--body);font-size:12.5px;font-weight:600;line-height:18px;color:var(--graphite);
  background:var(--wash);border-radius:999px;padding:0 8px}
.part .sub{margin:4px 0 0;color:var(--graphite);font-size:14px;max-width:68ch}

/* threat verdict (text and icon carry the meaning; colour only reinforces it) */
.tbox{display:flex;gap:14px;align-items:flex-start;padding:16px 18px;border:1px solid var(--rule);border-radius:8px}
.threat.high .tbox{background:var(--red-soft);border-color:var(--red-line);border-left:4px solid var(--red);padding-left:16px}
/* Critical only: a red top edge on the report and one short pulse on the alert icon */
.report:has(.sg.crit.on){border-top:3px solid var(--red)}
.threat.high h3{font-size:19px}
.threat.high .ticon{animation:alarm 1.1s ease-out .8s 2}
@keyframes alarm{from{box-shadow:0 0 0 0 var(--red-line)}to{box-shadow:0 0 0 12px transparent}}
.threat.sus .tbox{background:var(--amber-soft);border-color:var(--amber-line)}
.threat.none .tbox{padding:0;border:0}
.threat.none .tlead{color:var(--graphite);font-size:14px}
.threat.none h3{font-size:15px}
.ticon{flex:0 0 auto;width:28px;height:28px;border-radius:999px;display:grid;place-items:center;
  color:var(--sheet);background:var(--graphite)}
.ticon svg{width:16px;height:16px}
.threat.high .ticon{background:var(--red)} .threat.sus .ticon{background:var(--amber)}
.threat.none .ticon{background:var(--blue-soft);color:var(--blue-ink)}
.tmain{min-width:0}
.threat h3{line-height:28px}
.threat.high h3{color:var(--red-ink)} .threat.sus h3{color:var(--amber-ink)}
.tlead{margin:2px 0 0;color:var(--ink);max-width:66ch}
.treasons{margin:10px 0 0;padding-left:18px;display:grid;gap:2px;font-weight:600}
.tsmall{margin:10px 0 0;font-size:13px;color:var(--graphite);max-width:72ch}
.tsmall+.tsmall{margin-top:2px}

/* findings: one list of rows */
.flist{list-style:none;margin:12px 0 0;padding:0}
.frow{display:grid;grid-template-columns:92px minmax(0,1fr);gap:4px 16px;padding:16px 0;border-top:1px solid var(--rule)}
.frow:first-child{border-top:0;padding-top:6px}
.frow:last-child{padding-bottom:0}
.chip{justify-self:start;align-self:start;display:inline-block;margin-top:1px;padding:0 9px;font-size:12.5px;
  font-weight:600;line-height:22px;white-space:nowrap;border-radius:999px;color:var(--graphite);background:var(--wash)}
.chip.critical{color:var(--on-red);background:var(--red)}
.chip.warning{color:var(--amber-ink);background:var(--amber-soft)}
.chip.ok{color:var(--blue-ink);background:var(--blue-soft)}
.frow h4{margin:0;font-size:15px;font-weight:600;line-height:24px}
.fbody{margin:2px 0 0;color:var(--graphite);font-size:14px;max-width:68ch}
.fnote{margin:6px 0 0;font-size:13px;color:var(--ink);overflow-wrap:anywhere}
.evidence{margin:10px 0 0;border:1px solid var(--rule);border-radius:8px;background:var(--paper);overflow:hidden}
.evidence span{display:block;padding:6px 12px;font-size:12.5px;color:var(--graphite);border-bottom:1px solid var(--rule);background:var(--wash)}
.evidence code{display:block;padding:10px 12px;font-family:var(--mono);font-size:13px;line-height:1.55;
  color:var(--ink);white-space:pre-wrap;overflow-wrap:anywhere;max-height:240px;overflow:auto}
.evidence.alert{border-color:var(--red-line)}
.evidence.alert span{background:var(--red-soft);color:var(--red-ink);border-bottom-color:var(--red-line)}
.verify{display:inline-block;margin:8px 0 0;padding:0 10px;font-size:13px;font-weight:600;line-height:24px;border-radius:999px}
.verify.genuine{color:var(--blue-ink);background:var(--blue-soft)}
.verify.unver{color:var(--amber-ink);background:var(--amber-soft)}
.verify.invalid{color:var(--red-ink);background:var(--red-soft)}
.verify small{font-weight:500}
.fix{display:flex;gap:6px;align-items:center;margin:8px 0 0;font-size:13px;font-weight:600;color:var(--blue-ink)}
.fix svg{width:14px;height:14px;flex:0 0 auto}
details.fdet{margin:8px 0 0;font-size:13px;color:var(--graphite)}
details.fdet summary{cursor:pointer;width:max-content;max-width:100%}
details.fdet p{margin:6px 0 0;overflow-wrap:anywhere}
details.fdet code{font-family:var(--mono);font-size:12px;color:var(--ink)}

/* before/after reveal and cleaned text */
.reveal{margin:12px 0 0;padding:14px 16px;font-family:var(--mono);font-size:13px;line-height:1.8;
  white-space:pre-wrap;overflow-wrap:anywhere;max-height:280px;overflow:auto;color:var(--ink);
  background:var(--paper);border:1px solid var(--rule);border-radius:8px}
.chip-hidden{display:inline-block;margin:0 1px;padding:0 4px;font-family:var(--body);font-size:10.5px;font-weight:700;
  line-height:16px;vertical-align:1px;color:var(--sheet);background:var(--red);border-radius:4px}
.copyrow{margin-top:12px}
.copybtn.done{color:var(--blue-ink);border-color:var(--blue)}

/* action bar */
.actions{display:flex;flex-wrap:wrap;align-items:center;gap:10px 12px;padding:16px 24px;
  border-top:1px solid var(--rule);background:var(--paper)}
.exportmsg{flex:1 1 220px;margin:0;font-size:13px;color:var(--graphite);text-align:right}
.exportmsg:empty{display:none}

/* batch list */
.blist{list-style:none;margin:12px 0 0;padding:0}
.brow{display:flex;align-items:center;gap:6px 16px;padding:11px 0;border-top:1px solid var(--rule)}
.bcell{flex:0 0 140px;display:flex}
.brow:first-child{border-top:0}
.bname{flex:1 1 auto;min-width:0;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bstat{flex:0 1 auto;font-size:13.5px;color:var(--graphite);text-align:right}

/* footer */
.foot{max-width:1008px;margin:0 auto;padding:8px 24px 40px}
.foot p{margin:0;max-width:80ch;font-size:13px;color:var(--graphite)}

@media (max-width:720px){
  .verdict{grid-template-columns:1fr}
  .vmeta{padding:14px 0 0;border-left:0;border-top:1px solid var(--rule)}
}
@media (max-width:560px){
  .bar{height:auto;min-height:56px;flex-wrap:wrap;gap:6px 12px;padding:10px 16px}
  .area{display:none}
  main{padding:28px 16px 16px}
  h1{font-size:26px}
  .lead{font-size:15px}
  .inspect{padding:16px}
  #drop{padding:20px 16px;gap:14px;align-items:flex-start}
  .controls{gap:14px 20px}
  #run{width:100%;margin-left:0}
  .verdict,.part,.strip{padding-left:16px;padding-right:16px}
  .sg-label{font-size:12px}
  .sg.on .sg-label{font-size:12.5px}
  .cta,details.tech{padding-left:16px;padding-right:16px}
  .errmsg{margin-left:16px;margin-right:16px}
  .actions{padding:14px 16px}
  .actions .btn{flex:1 1 auto}
  .exportmsg{text-align:left}
  .frow{grid-template-columns:1fr}
  .brow{flex-wrap:wrap}
  .brow .bname{flex:1 1 60%}
  .brow .bstat{flex:1 0 100%;text-align:left}
  .foot{padding:8px 16px 32px}
}
@media (prefers-reduced-motion:reduce){
  *,*::before,*::after{animation:none!important;transition:none!important;scroll-behavior:auto!important}
  .sg.on .sg-bar{background:var(--c)}
}
</style>
</head>
<body>
<header class="topbar">
  <div class="bar">
    <span class="brand"><svg class="mark" viewBox="0 0 16 28" aria-hidden="true"><rect class="m-paper" x="1" y="1" width="14" height="26" rx="3.5"/><path class="m-dev" d="M1.75 15h12.5v8.5a2.75 2.75 0 0 1-2.75 2.75h-7a2.75 2.75 0 0 1-2.75-2.75z"/></svg>litmus</span>
    <span class="area">File inspection</span>
    <span class="local"><i aria-hidden="true"></i>Runs on this computer</span>
  </div>
</header>
<main>
  <h1>Inspect files</h1>
  <p class="lead">Find invisible characters, hidden file info and content credentials. litmus can remove
    them and checks that nothing you can see has changed.</p>

  <div class="sheet inspect scanner" id="scanner">
    <div class="seg source" role="tablist" aria-label="Input">
      <button id="tab-file" role="tab" aria-selected="true">Files</button>
      <button id="tab-text" role="tab" aria-selected="false">Paste text</button>
    </div>
    <div id="drop" role="button" tabindex="0" aria-label="Choose or drop files to analyse">
      <svg class="mark" viewBox="0 0 16 28" aria-hidden="true"><rect class="m-paper" x="1" y="1" width="14" height="26" rx="3.5"/><path class="m-dev" d="M1.75 15h12.5v8.5a2.75 2.75 0 0 1-2.75 2.75h-7a2.75 2.75 0 0 1-2.75-2.75z"/></svg>
      <span>
        <span class="dz-big">Drop files here or <u>choose files</u></span>
        <span class="dz-hint">Text and code, png, jpeg, gif, webp, svg, bmp, ico, tiff, heic/avif, pdf, docx / xlsx / pptx (inspection; cleaning where supported). You can select several files at once.</span>
      </span>
      <input id="file" type="file" multiple hidden>
    </div>
    <p id="chosen" aria-live="polite"></p>
    <textarea id="paste" class="hidden" aria-label="Text to check" placeholder="Paste text here. litmus shows and removes hidden characters without changing any word you can see."></textarea>
    <div class="controls">
      <div class="field">
        <span id="mode-label">Action</span>
        <span class="seg" role="radiogroup" aria-labelledby="mode-label">
          <label><input type="radio" name="mode" value="inspect" checked>Check</label>
          <label><input type="radio" name="mode" value="clean">Clean</label>
        </span>
      </div>
      <label class="field">Cleaning level
        <select id="profile">__PROFILE_OPTIONS__</select>
      </label>
      <label class="check" title="For source code: apply the clean-up even when litmus cannot verify the program is unchanged. Unverified results are clearly marked.">
        <input type="checkbox" id="force"> Allow unverified <small>(code only)</small>
      </label>
      <button id="run" class="btn primary" disabled>Check file</button>
    </div>
  </div>

  <div id="out" aria-live="polite"></div>
</main>
<footer class="foot">
  <p>litmus only checks what it can verify on your computer. A result with no findings means nothing hidden was found. It is not proof that a file is safe, and it does not show who (or what) made it.</p>
</footer>
<script>
const $=(s)=>document.querySelector(s);
const drop=$("#drop"),fileInput=$("#file"),runBtn=$("#run"),out=$("#out"),scanner=$("#scanner");
const paste=$("#paste"),tabFile=$("#tab-file"),tabText=$("#tab-text");
const MAX_FILE=16*1024*1024, MAX_FILES=300;
let picked=[];        // File[] in file mode
let source="file";    // "file" | "text"
function fmtBytes(n){return n<1024?n+" B":n<1048576?(n/1024).toFixed(1)+" KB":(n/1048576).toFixed(1)+" MB"}
function modeVerb(){return document.querySelector('input[name=mode]:checked').value==="clean"?"Clean":"Check";}
function refreshRun(){
  if(source==="text"){runBtn.disabled=paste.value.length===0;runBtn.textContent=modeVerb()+" text";}
  else{runBtn.disabled=picked.length===0;runBtn.textContent=modeVerb()+(picked.length>1?` ${picked.length} files`:" file");}
}
function baseName(f){return (f.webkitRelativePath||f.name||"").split("/").pop();}
function isJunk(f){const b=baseName(f);return b===".DS_Store"||b==="Thumbs.db"||b.startsWith("._")||b==="";}
function choose(files){
  const all=Array.from(files||[]).filter(f=>!isJunk(f));
  const oversized=all.filter(f=>f.size>MAX_FILE).length;
  const usable=all.filter(f=>f.size<=MAX_FILE);   // empty files are allowed
  picked=usable.slice(0,MAX_FILES);
  const capped=usable.length-picked.length;
  const el=$("#chosen");
  if(!picked.length){
    el.textContent=(files&&files.length)
      ? `Nothing to check. You selected ${files.length} item(s): ${oversized} over ${fmtBytes(MAX_FILE)}, the rest are system files.`
      : "";
  }else if(picked.length<=6){
    el.textContent="Selected: "+picked.map(f=>`${baseName(f)} (${fmtBytes(f.size)})`).join(", ");
  }else{
    el.textContent=`${picked.length} files selected.`
      +(oversized?` ${oversized} skipped (over ${fmtBytes(MAX_FILE)}).`:"")
      +(capped?` ${capped} beyond the ${MAX_FILES}-file limit.`:"");
  }
  refreshRun();
}
function setSource(s){source=s;
  tabFile.setAttribute("aria-selected",s==="file");tabText.setAttribute("aria-selected",s==="text");
  drop.classList.toggle("hidden",s!=="file");$("#chosen").classList.toggle("hidden",s!=="file");
  paste.classList.toggle("hidden",s!=="text");refreshRun();}
tabFile.addEventListener("click",()=>setSource("file"));
tabText.addEventListener("click",()=>setSource("text"));
paste.addEventListener("input",refreshRun);
document.querySelectorAll('input[name=mode]').forEach(el=>el.addEventListener("change",refreshRun));
drop.addEventListener("click",()=>fileInput.click());
drop.addEventListener("keydown",(e)=>{if(e.key==="Enter"||e.key===" "){e.preventDefault();fileInput.click();}});
fileInput.addEventListener("change",(e)=>choose(e.target.files));
["dragover","dragenter"].forEach(ev=>scanner.addEventListener(ev,(e)=>{e.preventDefault();scanner.classList.add("over");}));
["dragleave","drop"].forEach(ev=>scanner.addEventListener(ev,(e)=>{if(ev==="drop")e.preventDefault();scanner.classList.remove("over");}));
scanner.addEventListener("drop",(e)=>{e.preventDefault();scanner.classList.remove("over");if(e.dataTransfer.files.length)choose(e.dataTransfer.files);});
function toBase64(buf){const b=new Uint8Array(buf);let s="";const c=0x8000;for(let i=0;i<b.length;i+=c)s+=String.fromCharCode.apply(null,b.subarray(i,i+c));return btoa(s);}
// Escape for HTML text AND quoted attribute values. Every untrusted value
// (file names, summaries, details, engine strings) goes through this.
function esc(s){return String(s).replace(/[&<>"'`]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;","`":"&#96;"}[c]));}
// Own-property lookup, so a category named "constructor" never hits Object.prototype.
function own(o,k){return Object.prototype.hasOwnProperty.call(o,k)?o[k]:undefined;}
// Cleaned-file downloads: kept out of the HTML and attached as DOM properties.
let DLS=[];
let REPORTS=[];   // reports on screen, for "Export report (PDF)"
function dlLink(cls,b64,name,inner){DLS.push({b64:String(b64||""),name:String(name||"cleaned")});return `<a class="${esc(cls)}" data-dl="${esc(DLS.length-1)}">${inner}</a>`;}
const REDUCED=window.matchMedia&&window.matchMedia("(prefers-reduced-motion: reduce)").matches;

/* clear all input + result state without a browser refresh */
function resetAll(){
  picked=[];fileInput.value="";paste.value="";window.__cleaned=undefined;DLS=[];REPORTS=[];
  $("#chosen").textContent="";out.innerHTML="";refreshRun();
  (source==="text"?paste:drop).focus&&(source==="text"?paste.focus():drop.focus());
  window.scrollTo({top:0,behavior:REDUCED?"auto":"smooth"});
}
const RESET_ROW='<div class="actions"><button class="btn" id="exportbtn" title="Opens the detailed security report and your browser&#39;s print dialog. Choose &quot;Save as PDF&quot; to keep it."><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6"/><path d="M12 12v6"/><path d="m9 15 3 3 3-3"/></svg>Export report (PDF)</button><button class="btn quiet" id="resetbtn"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/></svg>Check another file</button><p class="exportmsg" id="exportmsg" role="status"></p></div>';
// "Export report (PDF)": render the detailed report on the server, show it in a
// new tab, and open the print dialog there ("Save as PDF"). The window is opened
// first, inside the click, so pop-up blockers allow it. The report page carries
// its own CSP that blocks all scripts.
const EXPORT_BLOCKED="Your browser blocked the report window. Allow pop-ups for this page, then try again.";
async function exportReport(){
  const msg=$("#exportmsg");
  if(!REPORTS.length)return;
  const w=window.open("","_blank");
  if(!w){if(msg)msg.textContent=EXPORT_BLOCKED;return;}
  if(msg)msg.textContent="Preparing the report…";
  w.document.write('<p style="font:16px sans-serif;margin:2rem">Preparing the security report…</p>');
  try{
    const res=await fetch("/api/security-report",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({reports:REPORTS})});
    const data=await res.json();
    if(!res.ok||typeof data.html!=="string")throw new Error(data.error||"no report");
    w.document.open();w.document.write(data.html);w.document.close();
    w.focus();setTimeout(()=>w.print(),300);
    if(msg)msg.textContent='The report opened in a new tab. In the print dialog, choose "Save as PDF".';
  }catch(e){
    w.close();
    if(msg)msg.textContent="The report could not be created: "+String(e&&e.message||e);
  }
}
// wire buttons that live inside freshly-rendered results
function wireResults(){
  out.querySelectorAll("a[data-dl]").forEach(a=>{const d=DLS[Number(a.dataset.dl)];if(!d)return;
    a.href="data:application/octet-stream;base64,"+d.b64;a.download=d.name;});
  const rb=$("#resetbtn");if(rb)rb.addEventListener("click",resetAll);
  const xb=$("#exportbtn");if(xb)xb.addEventListener("click",exportReport);
  const cb=$("#copybtn");
  if(cb)cb.addEventListener("click",async()=>{
    try{await navigator.clipboard.writeText(window.__cleaned||"");cb.classList.add("done");cb.textContent="Copied";}
    catch(e){cb.textContent="Copy failed. Select the text above.";}
  });
  const h=$("#verdict");if(h)h.focus({preventScroll:true});
  out.scrollIntoView({behavior:REDUCED?"auto":"smooth",block:"start"});
}

/* reveal hidden characters in a string as labelled chips (before/after view) */
function hiddenLabel(cp){
  if(cp===0x200B)return"ZWSP";if(cp===0x200C)return"ZWNJ";if(cp===0x200D)return"ZWJ";
  if(cp===0x2060)return"WJ";if(cp===0xFEFF)return"BOM";
  if(cp===0x200E)return"LRM";if(cp===0x200F)return"RLM";
  if((cp>=0x202A&&cp<=0x202E)||(cp>=0x2066&&cp<=0x2069))return"BIDI";
  if(cp===0x00AD)return"SHY";if(cp===0x034F)return"CGJ";if(cp===0x2800)return"BRAILLE";
  if(cp>=0xE0000&&cp<=0xE007F)return"TAG";
  if((cp>=0xFE00&&cp<=0xFE0F)||(cp>=0xE0100&&cp<=0xE01EF))return"VS";
  if(cp===0x00A0)return"NBSP";
  if((cp>=0x2000&&cp<=0x200A)||cp===0x202F||cp===0x205F||cp===0x3000)return"SPACE";
  if((cp<0x20&&cp!==0x09&&cp!==0x0A&&cp!==0x0D)||(cp>=0x7F&&cp<=0x9F))return"CTRL";
  return null;
}
function revealHidden(text){
  let html="",count=0;
  for(const ch of text){const cp=ch.codePointAt(0),label=hiddenLabel(cp);
    if(label){count++;html+=`<span class="chip-hidden" title="U+${esc(cp.toString(16).toUpperCase().padStart(4,"0"))}">${label}</span>`;}
    else html+=esc(ch);}
  return {html,count};
}

/* ---- plain-language translations (raw ids stay visible in small print) ---- */
const CATS={
  zero_width:{t:"Invisible characters",icon:"ghost",b:"Characters hidden between the letters that you can't see. They're sometimes used to secretly mark or track text."},
  unicode_tag_char:{t:"Hidden message characters",icon:"ghost",b:"Special invisible characters that can spell out a secret message inside ordinary-looking text."},
  bidi_control:{t:"Text-direction controls",icon:"ghost",b:"Hidden marks that can silently change the order text is displayed in."},
  exotic_space:{t:"Disguised spaces",icon:"ghost",b:"Spaces that look normal but are actually special characters — a common fingerprint of copy-pasted text."},
  other_invisible:{t:"Hidden formatting marks",icon:"ghost",b:"Invisible characters that don't change what you see on screen."},
  variation_selector:{t:"Invisible symbol modifiers",icon:"ghost",b:"Hidden marks that change how symbols display — and can also carry hidden data."},
  control_char:{t:"Machine control characters",icon:"ghost",b:"Old machine-instruction characters that don't belong in normal text."},
  byte_order_mark:{t:"Hidden file marker",icon:"ghost",b:"An invisible marker at the very start of the file."},
  mixed_script_word:{t:"Look-alike letters",icon:"text",b:"Letters from a different alphabet disguised as normal ones — the word looks right but isn't."},
  unicode_normalization:{t:"Non-standard letterforms",icon:"text",b:"Letters written in an unusual way that looks identical on screen."},
  mixed_line_endings:{t:"Mixed line breaks",icon:"text",b:"The file mixes two styles of line breaks — often a sign it was assembled from different tools."},
  markup_comment:{t:"Hidden comments",icon:"text",b:"Notes embedded in the file that don't show up when it's viewed normally."},
  c2pa_manifest:{t:"Content credentials",icon:"badge",b:"An embedded record of where this file came from — often added by AI tools or cameras. Removing it removes that record, not the picture."},
  png_metadata:{t:"Hidden image info",icon:"tag",b:"Extra information embedded in the image — software names, dates, descriptions — that isn't part of the picture itself."},
  jpeg_metadata:{t:"Hidden image info",icon:"tag",b:"Extra information embedded in the image — software names, dates, descriptions — that isn't part of the picture itself."},
  svg_metadata:{t:"Hidden image info",icon:"tag",b:"Extra information embedded in the graphic that isn't part of what it draws."},
  webp_metadata:{t:"Hidden image info",icon:"tag",b:"Extra information embedded in the image — software names, dates, descriptions — that isn't part of the picture itself."},
  gif_metadata:{t:"Hidden image info",icon:"tag",b:"Extra information embedded in the image — software names, comments, descriptions — that isn't part of the picture itself."},
  tiff_metadata:{t:"Hidden image info",icon:"tag",b:"Extra information embedded in the image — software names, dates, descriptions — that isn't part of the picture itself."},
  photo_location:{t:"Photo location (GPS)",icon:"tag",b:"GPS coordinates saved inside the photo. Anyone you share the file with can see where it was taken."},
  photo_exif:{t:"Camera details",icon:"tag",b:"Details the camera or phone saved inside the photo, such as the device model and when it was taken."},
  office_metadata:{t:"Hidden document info",icon:"tag",b:"Author name, company and other details saved inside the document. They travel with the file when you share it."},
  file_metadata:{t:"Hidden file info",icon:"tag",b:"Extra information embedded in the file that isn't part of its visible content."},
  pdf_info_dictionary:{t:"Hidden document info",icon:"tag",b:"Author, creation tool and dates embedded in the PDF — details that travel with the file when you share it."},
  pdf_xmp_metadata:{t:"Hidden document info (XMP)",icon:"tag",b:"An embedded record of the software that made this PDF and when. It isn't part of what the pages show."},
  /* structural threat indicators: s:1 also shows the detector's own summary */
  trailing_data:{t:"Extra data after the image",icon:"shield",s:1,b:"Bytes stored after the point where the image ends. Image viewers ignore them, so they can carry other content unseen."},
  embedded_file_signature:{t:"Another file hidden inside",icon:"shield",s:1,b:"litmus found the start of another file or a script (for example a ZIP archive or web code) inside this image, where none belongs. This is a known way to hide a payload."},
  type_mismatch:{t:"File type doesn't match its name",icon:"shield",s:1,b:"The file name says one type, but the content is a different type. Renaming a file can make other programs treat it the wrong way."},
  decompression_bomb_risk:{t:"Extremely large image size",icon:"shield",s:1,b:"The image declares a size so large that opening it can freeze or crash some apps."},
  malformed_container:{t:"Damaged or incomplete file",icon:"shield",s:1,b:"The file's structure is broken or cut short, so litmus could not check all of it."},
  corrupt_chunk:{t:"Damaged image section",icon:"shield",s:1,b:"Part of the image fails its built-in integrity check. It may be damaged, or it was changed after it was made."},
  scan_limited:{t:"Not fully checked",icon:"shield",s:1,b:"Part of this file was too large to check completely. litmus checked as much as its limits allow."},
  svg_active_content:{t:"Code that runs when opened",icon:"shield",s:1,b:"This drawing contains scripts or links that a web browser can run when you open the file. Ordinary pictures do not need them."},
  svg_foreign_object:{t:"Web content inside the drawing",icon:"shield",s:1,b:"The drawing embeds a block of web-page content. Diagram tools often use this for text labels."},
  svg_external_reference:{t:"Links to outside content",icon:"shield",s:1,b:"The drawing loads content from the internet when it is opened, which can tell another site that you opened it."},
  svg_xml_entities:{t:"XML entity declarations",icon:"shield",s:1,b:"The file defines XML entities. Old design tools use simple ones; complex ones can make XML readers load other files or use a lot of memory."},
  signature_match:{t:"Matches a known threat signature",icon:"shield",s:1,b:"A signature scanner on this computer (YARA or ClamAV) matched a rule to this file. The rule name is shown below."}
};
function catTitle(cat){const c=own(CATS,cat);return c?c.t:esc(String(cat).replace(/_/g," "));}
const SEV={critical:"Critical",warning:"Warning",notice:"Notice",info:"Info"};
const SEV_RANK={critical:0,warning:1,notice:2,info:3};
const KINDS={text:"Text",source_code:"Code",binary:"Image / binary"};

async function analyzeOne(name,b64,mode){
  const res=await fetch("/api/analyze",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({name,data_base64:b64,mode,profile:$("#profile").value,force:$("#force").checked})});
  const data=await res.json();
  if(!res.ok)throw new Error(data.error||"Unknown error.");
  return data;
}
function workingSheet(text){return `<section class="sheet report">${readingStrip("idle","in progress","scanning")}<p class="working" role="status">${text}</p></section>`;}
runBtn.addEventListener("click",async()=>{
  const mode=document.querySelector('input[name=mode]:checked').value;
  runBtn.disabled=true;scanner.classList.add("busy");
  const busyWord=mode==="clean"?"Cleaning":"Reading";
  try{
    if(source==="text"){
      const txt=paste.value;
      out.innerHTML=workingSheet(`${busyWord} your text…`);
      const bytes=new TextEncoder().encode(txt);
      const data=await analyzeOne("pasted.txt",toBase64(bytes.buffer),mode);
      renderSingle(data,mode,{name:"pasted text",originalText:txt});
    }else{
      const items=picked.slice();
      out.innerHTML=workingSheet(`${busyWord} ${items.length>1?items.length+" files":"your file"}…`);
      const results=[];
      for(const f of items){
        const label=f.webkitRelativePath||f.name;
        const buf=await f.arrayBuffer();
        let originalText=null;
        try{if(f.size<2_000_000)originalText=new TextDecoder("utf-8",{fatal:true}).decode(buf);}catch(e){}
        const data=await analyzeOne(f.name,toBase64(buf),mode);
        results.push({name:label,data,originalText});
      }
      if(results.length===1)renderSingle(results[0].data,mode,{name:results[0].name,originalText:results[0].originalText});
      else renderBatch(results,mode);
    }
  }catch(err){
    out.innerHTML=`<section class="sheet report" aria-labelledby="verdict">`+heroCard("err","The check did not finish",
      "litmus could not complete the check, and nothing was changed. Fix the problem below, then try again.",
      `<p class="errmsg">${esc(String(err&&err.message||err))}</p>`)+
      `<div class="actions"><button class="btn" id="resetbtn">Start over</button></div></section>`;
    wireResults();
  }
  finally{runBtn.disabled=false;scanner.classList.remove("busy");}
});

const ICON_DOWNLOAD='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 4v11"/><path d="m7 10 5 5 5-5"/><path d="M5 20h14"/></svg>';
const ICON_CHECK='<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>';
// The reading strip: three segments in fixed order. `kind` picks the active one
// ("idle"/"err" = none); `label` replaces the active segment's text.
const STRIP=[["ok","No issues found"],["warn","Warning"],["crit","Critical"]];
function readingStrip(kind,label,extra){
  const on=STRIP.find(x=>x[0]===kind);
  const name=label||(on?on[1]:"not available");
  return `<div class="strip${extra?" "+esc(extra):""}" role="img" aria-label="${esc("Reading: "+name)}">`+
    STRIP.map(x=>`<div class="${esc("sg "+x[0]+(x===on?" on":""))}" aria-hidden="true"><span class="sg-bar"></span>`+
      `<span class="sg-label">${esc(x===on?name:x[1])}</span></div>`).join("")+`</div>`;
}
// Reading of the file itself, from the threat verdict.
function fileReading(lvl,count){
  if(lvl==="high")return ["crit",""];
  if(lvl==="suspicious")return ["warn",""];
  return ["ok",count?"Hidden info only":""];
}

// The verdict head of a result: the reading strip, title, lead and file details.
function heroCard(kind,title,body,extra,meta,reading){
  return readingStrip(kind,reading)+
    `<div class="verdict"><div>`+
    `<h2 id="verdict" tabindex="-1">${title}</h2><p class="vlead">${body}</p></div>${meta||""}</div>${extra||""}`;
}

function friendlyReason(raw){
  const s=String(raw||"");
  if(s.includes("and neither does the cleaned version"))
    return "Your original code already has a syntax error, so litmus can't check that the clean-up leaves it working. Nothing was changed. Fix the error first, then try again.";
  if(s.includes("does not parse, so litmus cannot prove"))
    return "Your original code has a syntax error, so litmus can't prove the cleaned version behaves the same — the clean-up may even have repaired it. Nothing was changed. Review it, then turn on \u201callow unverified\u201d to apply it anyway.";
  if(s.includes("but a text check failed"))
    return "litmus proved the program itself is unchanged, but a check on the text around it failed, so it kept your original. Turn on \u201callow unverified\u201d to apply the clean-up anyway.";
  if(s.includes("EXIF orientation tag rotates or flips"))
    return "This photo uses a hidden setting that turns or flips it on screen. Removing the photo's hidden info would remove that setting and change how it looks, so litmus left it unchanged.";
  if(s.includes("stores additional images after its end marker"))
    return "This photo carries extra images (for example an HDR or motion-photo layer). Removing them would change how some screens show it, so litmus left it unchanged.";
  if(s.includes("SVG declares XML entities"))
    return "This drawing uses XML entities, a feature that can make XML readers load other files or use a lot of memory. litmus does not open or rewrite such files, so it was not changed.";
  if(s.includes("encrypted PDF"))
    return "This PDF is encrypted, so litmus can't rewrite it. It was not changed.";
  if(s.includes("unsupported binary type")||s.includes("not a supported image"))
    return "litmus can't clean this type of file yet — it can only show what it found. Your original was not changed.";
  if(s.includes("could not be proven")||s.includes("No structural validator"))
    return "This code is written in a language litmus can't double-check yet — and it never saves a change it can't verify. Your original is untouched.";
  if(s.includes("provably changed"))
    return "Removing the hidden characters would have changed how this code actually runs, so litmus stopped and kept your original exactly as it was.";
  if(s.includes("no longer parses"))
    return "The clean-up would have broken this file, so litmus refused and kept your original exactly as it was.";
  return "The result couldn't be verified as safe, so litmus kept your original exactly as it was.";
}

// Severity shown on a finding: a threat reason's level wins over the finding's own severity.
function sevOf(x,sec){
  const hit=sec&&(sec.reasons||[]).find(z=>z.category===x.category);
  if(hit&&hit.level==="high")return "critical";
  if(hit&&hit.level==="suspicious")return "warning";
  return own(SEV,x.severity)?x.severity:"info";
}
// The hidden content itself, where the inspector recorded it (bounded, escaped).
function hiddenContent(x){
  const d=x.details||{};
  if(x.category==="trailing_data"&&d.content_kind==="text"&&d.content)return {text:d.content,more:d.content_more};
  if(x.category==="embedded_file_signature"&&Array.isArray(d.hits)){
    const h=d.hits.find(z=>z&&z.excerpt);if(h)return {text:h.excerpt,more:h.excerpt_more};}
  return null;
}
function findingRow(x,sec,shown,mode){
  const c=own(CATS,x.category)||{t:catTitle(x.category),b:esc(x.summary)};
  const s=sevOf(x,sec);
  let html=`<li class="frow"><span class="chip ${esc(s)}">${SEV[s]}</span><div>`+
    `<h4>${c.t}</h4><p class="fbody">${c.b}</p>`;
  if(x.locations&&x.locations[0]&&x.locations[0].line)
    html+=`<p class="fnote">First seen at line ${esc(x.locations[0].line)}${x.count>1?", "+esc(x.count)+" in total":""}</p>`;
  const hc=hiddenContent(x);
  if(hc&&!shown.has(hc.text)){
    shown.add(hc.text);
    html+=`<div class="evidence alert"><span>Hidden content litmus found</span><code>${esc(hc.text)}</code></div>`;
    if(hc.more)html+=`<p class="fnote">${esc(hc.more)} more characters not shown</p>`;
  }
  if(x.details&&x.details.decoded_ascii_payload)
    html+=`<div class="evidence alert"><span>Hidden message litmus decoded</span><code>${esc(x.details.decoded_ascii_payload)}</code></div>`;
  // C2PA / content-credential verification verdict
  if(x.category==="c2pa_manifest"){
    const d=x.details||{},v=d.verification;
    if(v==="performed"&&d.validity==="valid")
      html+=`<span class="verify genuine">Signature verified: genuine credential</span>`;
    else if(v==="performed"&&d.validity==="invalid")
      html+=`<span class="verify invalid">Signature invalid: this credential may have been tampered with</span>`;
    else if(v==="performed")
      html+=`<span class="verify genuine">Manifest read and verified</span>`;
    else if(v==="failed")
      html+=`<span class="verify unver">Present, but its signature could not be verified</span>`;
    else
      html+=`<span class="verify unver">Present, signature not verified <small>(install the c2pa extra to verify)</small></span>`;
  }
  // GPS location call-out
  if(x.category==="photo_location"&&x.details&&x.details.gps_latitude!=null)
    html+=`<div class="evidence"><span>Location this photo reveals</span><code>${esc(x.details.gps_latitude)}, ${esc(x.details.gps_longitude)}</code></div>`;
  if(x.removable_by&&x.removable_by.length)
    html+=`<p class="fix">${ICON_CHECK}${mode==="clean"?"litmus can remove this.":"litmus can remove this. Choose Clean to remove it."}</p>`;
  // raw detector output stays available, collapsed
  html+=`<details class="fdet"><summary>Technical details</summary>`+
    (x.summary?`<p>${esc(x.summary)}</p>`:"")+
    `<p>Reference <code>${esc(x.category)}</code>, ${esc(String(x.evidence_class).replace(/_/g," "))}</p></details></div></li>`;
  return html;
}

/* ---- threat verdict (from report.security; absent in old reports) ---- */
const SCOPE_NOTE="litmus checks file structure for hidden content and threat indicators. It is not an antivirus and cannot catch every malicious file.";
const THREAT={
  high:{cls:"high",role:"alert",icon:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M12 8v5"/><path d="M12 16.5v.5"/><path d="M10.3 3.9 2.4 18a2 2 0 0 0 1.7 3h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/></svg>',title:"Possible threat found",lead:"This file has structural signs that are used to hide harmful content. Check where it came from before you open it in other apps."},
  suspicious:{cls:"sus",role:"status",icon:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"><path d="M12 6v8"/><path d="M12 18v.5"/></svg>',title:"Something unusual found",lead:"This file has details that ordinary files rarely have. They are not proof of harm, but they are worth a look."},
  none_found:{cls:"none",role:"status",icon:'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.6" stroke-linecap="round"><path d="M7 12h10"/></svg>',title:"No threat indicators found",lead:""}
};
function engineList(engines){return (engines||[]).map(e=>e==="structural"?"structural checks":esc(e)).join(", ");}
function threatBanner(sec){
  const k=sec&&own(THREAT,sec.threat_level);
  if(!k)return "";
  let body;
  if(sec.threat_level==="none_found")body=`<p class="tlead">${esc(sec.note||"")}</p>`;
  else body=`<p class="tlead">${k.lead}</p><ul class="treasons">`+
    (sec.reasons||[]).map(x=>`<li>${catTitle(x.category)}</li>`).join("")+`</ul>`;
  return `<section class="part threat ${k.cls}" role="${k.role}"><div class="tbox"><span class="ticon" aria-hidden="true">${k.icon}</span><div class="tmain">`+
    `<h3>${k.title}</h3>${body}`+
    `<p class="tsmall">Checked by: ${engineList(sec.engines)}</p><p class="tsmall">${SCOPE_NOTE}</p></div></div></section>`;
}
function threatLevel(r){return r&&r.security?r.security.threat_level:null;}

function renderSingle(data,mode,ctx){
  ctx=ctx||{};
  const r=data.report,a=r.artifact,f=r.inspection.findings||[];
  const t=r.transformation;REPORTS=[r];
  const isText=a.kind==="text"||a.kind==="source_code";
  const lvl=threatLevel(r);
  DLS=[];

  /* 1 — verdict: [strip kind, title, lead, extra, reading label]. The strip shows the
     file's threat reading, except a cleaned copy, which reads as the clean result. */
  const fr=fileReading(lvl,f.length);
  let v;
  if(mode==="clean"&&t&&(t.performed||t.rejected_reason)){
    if(t.accepted&&data.output_base64){
      const proven=r.validation&&r.validation.all_passed===true;
      const cta=`<div class="cta">`+dlLink("btn primary",data.output_base64,data.output_name,ICON_DOWNLOAD+"Download clean file")+`<span class="ctanote">Your original stays unchanged on your computer.</span></div>`;
      v=proven?["ok","Your file is clean","litmus removed the hidden extras, then checked that everything you can see stayed exactly the same.",cta,"Cleaned and verified"]
        :["warn","Cleaned, please review","The clean-up was applied at your request, but litmus couldn't verify that the result is unchanged. Review it before you use it.",cta,"Cleaned, not verified"];
    }else if(t.accepted&&f.length){
      v=[fr[0],"Nothing litmus can remove","litmus found the items listed below, but it has no proven way to remove them from this file. Your original was not changed.","",fr[1]];
    }else if(t.accepted){
      v=["ok","Nothing to clean","This file has no hidden content to remove.",""];
    }else{
      const details=`<details class="tech"><summary>Technical details</summary><p>${esc(t.rejected_reason||"")}</p></details>`;
      v=[fr[0],"Your file wasn't changed",friendlyReason(t.rejected_reason),details,fr[1]];
    }
  }else if(f.length===0){
    v=["ok","Nothing hidden here","litmus checked for invisible characters, hidden info and content credentials, and found none it can detect.",""];
  }else{
    const threat=lvl==="high"||lvl==="suspicious";
    const worth=threat||f.some(x=>x.severity==="warning");
    v=[fr[0],`Found ${f.length} hidden ${f.length===1?"thing":"things"}`,
      (threat?"Some of it is a sign of a possible threat. ":worth?"None of it is a threat sign, but some of it is worth removing. ":"None of it is a threat sign. ")+
      "Switch to <b>Clean</b> and litmus will strip out what it can without touching anything visible.","",fr[1]];
  }
  const meta=`<dl class="vmeta">`+
    `<div><dt>File</dt><dd class="fname">${esc(ctx.name||"file")}</dd></div>`+
    `<div><dt>Type</dt><dd>${own(KINDS,a.kind)||esc(a.kind)}${a.language?", "+esc(a.language):""}</dd></div>`+
    `<div><dt>Size</dt><dd>${fmtBytes(a.size_bytes)}</dd></div>`+
    `<div><dt>Fingerprint</dt><dd class="mono" title="SHA-256 of this exact input">${esc(a.sha256.slice(0,12))}&hellip;</dd></div></dl>`;
  let html=`<section class="sheet report" aria-labelledby="verdict">`+heroCard(v[0],v[1],v[2],v[3],meta,v[4]);

  /* 2 — threat verdict, above the findings */
  html+=threatBanner(r.security);

  /* 3 — reveal: show WHERE the hidden characters are */
  if(ctx.originalText){
    const rev=revealHidden(ctx.originalText);
    if(rev.count>0)
      html+=`<section class="part"><h3>Where the hidden characters are <span class="count">${rev.count}</span></h3>`+
        `<p class="sub">Your text with every invisible character shown as a red marker. The visible words stay exactly as they are.</p>`+
        `<pre class="reveal">${rev.html}</pre></section>`;
  }

  /* 4 — findings, most serious first */
  if(f.length){
    const shown=new Set();
    const rows=f.slice().sort((p,q)=>SEV_RANK[sevOf(p,r.security)]-SEV_RANK[sevOf(q,r.security)]);
    html+=`<section class="part"><h3>What's hiding in there <span class="count">${f.length}</span></h3><ul class="flist">`+
      rows.map(x=>findingRow(x,r.security,shown,mode)).join("")+`</ul></section>`;
  }

  /* 5 — cleaned text output with copy button (paste mode) */
  if(mode==="clean"&&isText&&t&&t.accepted&&data.output_base64){
    const cleaned=new TextDecoder().decode(Uint8Array.from(atob(data.output_base64),c=>c.charCodeAt(0)));
    window.__cleaned=cleaned;
    html+=`<section class="part"><h3>Your clean text</h3><pre class="reveal" id="cleanout">${esc(cleaned)}</pre>`+
      `<div class="copyrow"><button class="btn copybtn" id="copybtn"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/></svg>Copy clean text</button></div></section>`;
  }

  html+=RESET_ROW+`</section>`;
  out.innerHTML=html;
  wireResults();
}

/* multi-file batch view */
function renderBatch(results,mode){
  let cleaned=0,kept=0,high=0,sus=0,hiddenOnly=0,assessed=0;DLS=[];
  REPORTS=results.map(it=>it.data.report);
  const rows=results.map((it)=>{
    const r=it.data.report,f=r.inspection.findings||[],t=r.transformation;
    const lvl=threatLevel(r);
    if(lvl!==null)assessed++;
    let dot="ok",label="Clear",stat="Nothing hidden";
    if(mode==="clean"&&t&&(t.performed||t.rejected_reason)){
      if(t.accepted&&it.data.output_base64){label="Cleaned";stat="Clean copy ready";cleaned++;}
      else if(t.accepted){stat="Already clean";}
      else{dot="info";label="Not changed";stat="Kept unchanged";kept++;}
    }else if(f.length){dot="info";label="Hidden info";stat=`${f.length} hidden ${f.length===1?"item":"items"}`;}
    if(lvl==="high"){high++;dot="critical";label="Critical";stat="Possible threat, "+stat.toLowerCase();}
    else if(lvl==="suspicious"){sus++;dot="warning";label="Warning";stat="Something unusual, "+stat.toLowerCase();}
    else if(f.length)hiddenOnly++;
    const dl=(mode==="clean"&&it.data.output_base64)
      ? dlLink("btn small",it.data.output_base64,it.data.output_name||it.name,ICON_DOWNLOAD+"Download"):"";
    return `<li class="brow"><span class="bcell"><span class="chip ${dot}">${label}</span></span>`+
      `<span class="bname" title="${esc(it.name)}">${esc(it.name)}</span><span class="bstat">${esc(stat)}</span>${dl}</li>`;
  }).join("");

  const total=results.length,attention=high+sus;
  const plural=(n,one,many)=>n===1?one:many;
  const hiddenNote=hiddenOnly?` ${hiddenOnly} ${attention?"more ":""}${plural(hiddenOnly,"file has","files have")} hidden information that is not a threat.`:"";
  const keptNote=kept?` ${kept} ${plural(kept,"was","were")} kept unchanged because litmus could not clean ${plural(kept,"it","them")} safely (see the rows marked below).`:"";
  let title,lead,reading="";
  if(mode==="clean"){
    title=`Cleaned ${cleaned} of ${total} files`;
    lead=cleaned?"Download each cleaned file below. Every original stays unchanged on your computer."+keptNote
      :kept?"No files were changed."+keptNote:"None of these needed changes. They were already clean.";
    if(!attention&&cleaned)reading="Cleaned";
  }else if(attention){
    title=`${attention} of ${total} files need attention`;
    lead="The marked rows below show which ones."+hiddenNote+" Switch to Clean to strip what litmus can.";
  }else if(hiddenOnly){
    title=`${hiddenOnly} of ${total} files have hidden information`;
    lead="None of it is a threat sign. Switch to Clean to strip what litmus can.";
    reading="Hidden info only";
  }else{
    title=`All ${total} files look clean`;
    lead="No invisible characters, embedded info or content credentials detected in any of them.";
  }
  const kind=high?"crit":sus?"warn":"ok";
  const meta=`<dl class="vmeta"><div><dt>Files</dt><dd>${total}</dd></div>`+
    `<div><dt>Critical</dt><dd>${high}</dd></div><div><dt>Warning</dt><dd>${sus}</dd></div>`+
    `<div><dt>Hidden info</dt><dd>${hiddenOnly}</dd></div></dl>`;
  let html=`<section class="sheet report" aria-labelledby="verdict">`+heroCard(kind,title,lead,"",meta,reading);
  if(attention){
    const k=high?THREAT.high:THREAT.suspicious;
    html+=`<section class="part threat ${k.cls}" role="${k.role}"><div class="tbox"><span class="ticon" aria-hidden="true">${k.icon}</span><div class="tmain">`+
      `<h3>${attention} of ${total} files look suspicious</h3>`+
      `<p class="tlead">${[high?high+" critical":"",sus?sus+" warning":""].filter(Boolean).join(", ")}. Check each of those files on its own to see why.</p>`+
      `<p class="tsmall">${SCOPE_NOTE}</p></div></div></section>`;
  }else if(assessed){
    html+=`<section class="part threat none" role="status"><div class="tbox"><span class="ticon" aria-hidden="true">${THREAT.none_found.icon}</span><div class="tmain">`+
      `<h3>No threat indicators found in these files</h3><p class="tlead">That is not proof that they are safe.</p>`+
      `<p class="tsmall">${SCOPE_NOTE}</p></div></div></section>`;
  }
  html+=`<section class="part"><h3>Results for each file <span class="count">${total}</span></h3><ul class="blist">${rows}</ul></section>`;
  html+=RESET_ROW+`</section>`;
  out.innerHTML=html;
  wireResults();
}

setSource("file");
</script>
</body>
</html>
""".replace("__PROFILE_OPTIONS__", _PROFILE_OPTIONS)
