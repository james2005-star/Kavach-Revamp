"""Build one self-contained HTML page to zoom and explore REAL session maps drawn by Kavach's Mapper.

Input: graph.json files written by the Mapper (crispwisp data set, MIT). These are real people's
sessions, so file names and host names are NOT put in the page: files and hosts get numbers.
Program names (curl, git, ...) and agent roles are kept.
Usage: python3 build_explorer.py OUT.html "Title 1" graph1.json "Title 2" graph2.json ...
"""
import json, sys
import networkx as nx

out, args = sys.argv[1], sys.argv[2:]
maps = []
for title, src in zip(args[0::2], args[1::2]):
    d = json.load(open(src))
    kind = {n["id"]: n["kind"] for n in d["nodes"]}
    lab = {n["id"]: str(n.get("label", "")) for n in d["nodes"]}
    G = nx.Graph(); G.add_nodes_from(kind)
    edges = []
    for e in d["edges"]:
        if e["src"] in kind and e["dst"] in kind:
            G.add_edge(e["src"], e["dst"]); edges.append((e["src"], e["dst"], e["kind"], int(e.get("count", 1))))
    pos = nx.spring_layout(G, seed=7, k=1.6 / max(1, len(G)) ** 0.5, iterations=300)
    ids = sorted(kind)
    idx = {n: i for i, n in enumerate(ids)}
    counters = {"agent": 0, "file": 0, "host": 0}
    names = {}
    for n in ids:
        k = kind[n]
        if k == "agent":
            if n.endswith(":main"): names[n] = "main agent"
            else: counters["agent"] += 1; names[n] = f"sub-agent {counters['agent']}"
        elif k == "command": names[n] = lab[n][:24]            # program name only
        elif k == "host": counters["host"] += 1; names[n] = f"outside host {counters['host']}"
        else: counters["file"] += 1; names[n] = f"file {counters['file']}"   # real name hidden
    maps.append({"title": title,
                 "nodes": [{"k": kind[n], "n": names[n], "x": round(float(pos[n][0]), 4), "y": round(float(pos[n][1]), 4)} for n in ids],
                 "edges": [[idx[a], idx[b], k, c] for a, b, k, c in edges]})
    print(title, len(ids), len(edges))

PAGE = r"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,user-scalable=no">
<title>Kavach real session maps</title>
<style>
:root{--bg:#fbfaf7;--ink:#14213d;--muted:#5b6472;--line:#d5dae1;--card:#ffffff;--teal:#0f766e}
*{box-sizing:border-box} html,body{margin:0;height:100%;background:var(--bg);color:var(--ink);font-family:-apple-system,"Helvetica Neue",Helvetica,Arial,sans-serif;overflow:hidden}
#top{position:fixed;left:0;right:0;top:0;padding:10px 14px 8px;background:var(--bg);border-bottom:1px solid var(--line);z-index:3}
#brand{font-size:12px;font-weight:700;letter-spacing:4px;color:var(--teal)}
#title{font-size:18px;font-weight:700;margin:2px 0 6px}
.row{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
button,.chip{font:inherit;font-size:14px;border:1.5px solid var(--line);background:var(--card);color:var(--ink);border-radius:999px;padding:6px 12px}
button.on{background:var(--teal);border-color:var(--teal);color:#fff}
.chip{display:inline-flex;gap:6px;align-items:center;user-select:none}
.chip.off{opacity:.4}
.sw{width:12px;height:12px;display:inline-block}
#stage{position:fixed;left:0;right:0;top:0;bottom:0;touch-action:none}
svg{width:100%;height:100%;display:block}
#info{position:fixed;left:10px;right:10px;bottom:10px;background:var(--card);border:1.5px solid var(--line);border-radius:14px;padding:10px 14px;font-size:15px;z-index:3;max-height:38%;overflow:auto}
#info b{font-size:16px}
#info .m{color:var(--muted);font-size:13px}
#zoom{position:fixed;right:10px;top:150px;display:flex;flex-direction:column;gap:6px;z-index:3}
#zoom button{width:44px;height:44px;border-radius:12px;font-size:22px;padding:0}
</style></head><body>
<div id="top"><div id="brand">KAVACH</div><div id="title"></div>
<div class="row" id="maps"></div>
<div class="row" id="kinds" style="margin-top:6px"></div></div>
<div id="zoom"><button id="zin">+</button><button id="zout">&minus;</button><button id="zfit" style="font-size:13px">fit</button></div>
<div id="stage"><svg id="svg"><g id="view"><g id="edges"></g><g id="nodes"></g><g id="labels"></g></g></svg></div>
<div id="info"></div>
<script>
const MAPS = __DATA__;
const COL = {agent:"#14213d",command:"#6d5bd0",file:"#0f766e",host:"#b42318"};
const KNAME = {agent:"agents",command:"programs run",file:"files touched",host:"outside hosts"};
const ECOL = {read:"#0f766e",searched:"#0f766e",wrote:"#b45309",edited:"#b45309",deleted:"#b45309",ran:"#6d5bd0",executed:"#6d5bd0",fetched:"#b42318",sent:"#b42318",started:"#14213d"};
const NS = "http://www.w3.org/2000/svg";
const svg = document.getElementById("svg"), view = document.getElementById("view");
let cur = 0, T = {x:0,y:0,s:1}, hidden = {}, sel = -1, P = [];
function el(tag, attrs){const e=document.createElementNS(NS,tag);for(const k in attrs)e.setAttribute(k,attrs[k]);return e;}
function apply(){view.setAttribute("transform",`translate(${T.x},${T.y}) scale(${T.s})`);
  const inv = 1/T.s;
  document.querySelectorAll("#labels text").forEach(t=>t.setAttribute("font-size",13*inv));
  document.querySelectorAll("#edges line").forEach(l=>l.setAttribute("stroke-width",(l.dataset.h==="1"?2.6:1.2)*inv));
  document.getElementById("labels").style.display = (T.s>1.7||MAPS[cur].nodes.length<=90||sel>=0)?"":"none";}
function fit(){const r=svg.getBoundingClientRect();const top=document.getElementById("top").offsetHeight+10, bot=document.getElementById("info").offsetHeight+20;
  const w=r.width-30, h=r.height-top-bot; T.s=Math.min(w,h)/1000; T.x=15+(w-1000*T.s)/2; T.y=top+(h-1000*T.s)/2; apply();}
function summary(){const m=MAPS[cur];const c={};m.nodes.forEach(n=>c[n.k]=(c[n.k]||0)+1);
  document.getElementById("info").innerHTML=`<b>${m.title}</b><div class="m">${c.agent||0} agents, ${c.command||0} programs run, ${c.file||0} files touched, ${c.host||0} outside hosts, ${m.edges.length} links.</div><div class="m">Pinch or scroll to zoom, drag to move, tap a mark to see what it is joined to. This is a real session map drawn by Kavach's Mapper from a public recorded session (crispwisp data set, MIT licence). File and host names are hidden for privacy.</div>`;}
function draw(){const m=MAPS[cur];document.getElementById("title").textContent=m.title;
  const xs=m.nodes.map(n=>n.x), ys=m.nodes.map(n=>n.y);const x0=Math.min(...xs),x1=Math.max(...xs),y0=Math.min(...ys),y1=Math.max(...ys);
  P=m.nodes.map(n=>[(n.x-x0)/((x1-x0)||1)*1000,(n.y-y0)/((y1-y0)||1)*1000]);
  const ge=document.getElementById("edges"),gn=document.getElementById("nodes"),gl=document.getElementById("labels");ge.innerHTML=gn.innerHTML=gl.innerHTML="";
  m.edges.forEach((e,i)=>{const l=el("line",{x1:P[e[0]][0],y1:P[e[0]][1],x2:P[e[1]][0],y2:P[e[1]][1],stroke:ECOL[e[2]]||"#9aa3ad",opacity:.5});l.dataset.i=i;ge.appendChild(l);});
  m.nodes.forEach((n,i)=>{let s;const [x,y]=P[i];
    if(n.k==="agent")s=el("rect",{x:x-9,y:y-9,width:18,height:18,rx:4});
    else if(n.k==="host")s=el("circle",{cx:x,cy:y,r:10});
    else if(n.k==="command")s=el("circle",{cx:x,cy:y,r:5.5});
    else s=el("rect",{x:x-4.5,y:y-4.5,width:9,height:9});
    s.setAttribute("fill",COL[n.k]||"#9aa3ad");s.dataset.i=i;s.style.cursor="pointer";gn.appendChild(s);
    const hit=el("circle",{cx:x,cy:y,r:16,fill:"transparent"});hit.dataset.i=i;gn.appendChild(hit);
    if(n.k!=="file"){const t=el("text",{x:x+12,y:y+4,fill:COL[n.k]});t.textContent=n.n;t.dataset.i=i;if(n.k==="agent"||n.k==="host")t.setAttribute("font-weight","700");gl.appendChild(t);}});
  sel=-1;filter();summary();fit();}
function filter(){const m=MAPS[cur];
  document.querySelectorAll("#nodes [data-i],#labels [data-i]").forEach(s=>{s.style.display=hidden[m.nodes[+s.dataset.i].k]?"none":"";});
  document.querySelectorAll("#edges line").forEach(l=>{const e=m.edges[+l.dataset.i];l.style.display=(hidden[m.nodes[e[0]].k]||hidden[m.nodes[e[1]].k])?"none":"";});}
function pick(i){const m=MAPS[cur];sel=i;const nb=new Set([i]);const by={};
  document.querySelectorAll("#edges line").forEach(l=>{const e=m.edges[+l.dataset.i];const on=(e[0]===i||e[1]===i);l.dataset.h=on?"1":"0";l.setAttribute("opacity",on?.95:.07);
    if(on){const o=e[0]===i?e[1]:e[0];nb.add(o);(by[e[2]]=by[e[2]]||[]).push(m.nodes[o].n);}});
  document.querySelectorAll("#nodes [fill]:not([fill=transparent])").forEach(s=>s.setAttribute("opacity",nb.has(+s.dataset.i)?1:.15));
  document.querySelectorAll("#labels text").forEach(t=>t.style.display=nb.has(+t.dataset.i)?"":"none");
  const n=m.nodes[i];let h=`<b>${n.n}</b> <span class="m">(${KNAME[n.k]||n.k}; ${nb.size-1} joined)</span>`;
  for(const k in by){const u=[...new Set(by[k])];h+=`<div><span style="color:${ECOL[k]||"#5b6472"};font-weight:700">${k}</span>: ${u.slice(0,14).join(", ")}${u.length>14?` and ${u.length-14} more`:""}</div>`;}
  h+=`<div class="m">Tap empty space to clear.</div>`;document.getElementById("info").innerHTML=h;apply();}
function clearSel(){sel=-1;document.querySelectorAll("#edges line").forEach(l=>{l.dataset.h="0";l.setAttribute("opacity",.5);});
  document.querySelectorAll("#nodes [fill]:not([fill=transparent])").forEach(s=>s.setAttribute("opacity",1));
  document.querySelectorAll("#labels text").forEach(t=>t.style.display="");filter();summary();apply();}
function zoomAt(cx,cy,f){const s=Math.max(.15,Math.min(40,T.s*f));f=s/T.s;T.x=cx-(cx-T.x)*f;T.y=cy-(cy-T.y)*f;T.s=s;apply();}
const pts=new Map();let moved=false,lastD=0;
svg.addEventListener("pointerdown",e=>{svg.setPointerCapture(e.pointerId);pts.set(e.pointerId,[e.clientX,e.clientY]);moved=false;lastD=0;});
svg.addEventListener("pointermove",e=>{if(!pts.has(e.pointerId))return;const p=pts.get(e.pointerId);const dx=e.clientX-p[0],dy=e.clientY-p[1];pts.set(e.pointerId,[e.clientX,e.clientY]);
  if(pts.size===1){if(Math.abs(dx)+Math.abs(dy)>2)moved=true;T.x+=dx;T.y+=dy;apply();}
  else if(pts.size===2){moved=true;const a=[...pts.values()];const d=Math.hypot(a[0][0]-a[1][0],a[0][1]-a[1][1]);if(lastD)zoomAt((a[0][0]+a[1][0])/2,(a[0][1]+a[1][1])/2,d/lastD);lastD=d;}});
function up(e){const was=pts.size;pts.delete(e.pointerId);lastD=0;if(was===1&&!moved){const t=document.elementFromPoint(e.clientX,e.clientY);if(t&&t.dataset&&t.dataset.i!==undefined&&t.closest("#nodes,#labels"))pick(+t.dataset.i);else clearSel();}}
svg.addEventListener("pointerup",up);svg.addEventListener("pointercancel",e=>{pts.delete(e.pointerId);lastD=0;});
svg.addEventListener("wheel",e=>{e.preventDefault();zoomAt(e.clientX,e.clientY,e.deltaY<0?1.15:1/1.15);},{passive:false});
document.getElementById("zin").onclick=()=>zoomAt(innerWidth/2,innerHeight/2,1.4);
document.getElementById("zout").onclick=()=>zoomAt(innerWidth/2,innerHeight/2,1/1.4);
document.getElementById("zfit").onclick=()=>fit();
const mb=document.getElementById("maps");MAPS.forEach((m,i)=>{const b=document.createElement("button");b.textContent=m.title.replace(/^A real session map: /,"");b.onclick=()=>{cur=i;[...mb.children].forEach((c,j)=>c.classList.toggle("on",j===i));draw();};if(i===0)b.classList.add("on");mb.appendChild(b);});
const kb=document.getElementById("kinds");Object.keys(KNAME).forEach(k=>{const c=document.createElement("span");c.className="chip";c.innerHTML=`<span class="sw" style="background:${COL[k]};border-radius:${k==="agent"||k==="file"?"3px":"50%"}"></span>${KNAME[k]}`;c.onclick=()=>{hidden[k]=!hidden[k];c.classList.toggle("off",!!hidden[k]);filter();};kb.appendChild(c);});
addEventListener("resize",fit);draw();
</script></body></html>"""
open(out, "w").write(PAGE.replace("__DATA__", json.dumps(maps, separators=(",", ":"))))
