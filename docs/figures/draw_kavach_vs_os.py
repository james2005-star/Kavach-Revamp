W,H=1260,800
C={"gray":("#F1EFE8","#5F5E5A","#2C2C2A"),"amber":("#FAEEDA","#854F0B","#633806"),"teal":("#E1F5EE","#0F6E56","#085041"),
   "coral":("#FAECE7","#993C1D","#712B13"),"purple":("#EEEDFE","#534AB7","#3C3489"),"navy":("#1F2A5C","#1F2A5C","#FFFFFF"),"green":("#DCFCE7","#15803D","#14532D")}
o=[f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
 '<defs><marker id="a" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#5F5E5A"/></marker>',
 '<marker id="o" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto"><path d="M0,0 L10,5 L0,10 z" fill="#B45309"/></marker></defs>',
 f'<rect width="{W}" height="{H}" fill="#fff"/>','<style>text{font-family:Helvetica,Arial,sans-serif}</style>']
def txt(x,y,t,size=13,col="#444441",bold=False,anchor="middle"):
    b=' font-weight="bold"' if bold else ''
    o.append(f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-size="{size}" fill="{col}"{b}>{t}</text>')
def box(x,y,w,h,c,t,s=None,dash=False):
    f,st,tc=C[c]; d=' stroke-dasharray="6 4"' if dash else ''
    o.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="9" fill="{f}" stroke="{st}" stroke-width="1.5"{d}/>')
    if not t: return
    if s: txt(x+w/2,y+h/2-3,t,15,tc,True); txt(x+w/2,y+h/2+15,s,12,tc)
    else: txt(x+w/2,y+h/2+5,t,15,tc,True)
def arr(x1,y1,x2,y2,col="#5F5E5A",m="a"): o.append(f'<path d="M{x1},{y1} L{x2},{y2}" stroke="{col}" stroke-width="1.6" fill="none" marker-end="url(#{m})"/>')
def chip(x,y,w,t,good):
    f,st,tc=(C["green"] if good else C["coral"]); o.append(f'<rect x="{x}" y="{y}" width="{w}" height="30" rx="15" fill="{f}" stroke="{st}"/>')
    txt(x+w/2,y+20,("✓ " if good else "✗ ")+t,13,tc,True)
cols=[20,440,860]; cw=380
for x,(h,sub) in zip(cols,[("HOLMES / SLEUTH","watch from the side"),("Linux seccomp-notify / CamQuery","sit in the path"),("KAVACH","both, for a team of agents")]):
    o.append(f'<rect x="{x}" y="14" width="{cw}" height="742" rx="14" fill="{"#FFF8EE" if x==860 else "#FAFAF8"}" stroke="#E3E5DE"/>')
    txt(x+cw/2,48,h,19,"#14213D" if x<860 else "#C2410C",True); txt(x+cw/2,70,sub,14,"#6B7584")
x=cols[0]+30; w=cw-60; ys=[95,190,285,380,475]
box(x,ys[0],w,62,"gray","Programs on a computer","run, read, write, connect")
box(x,ys[1],w,62,"gray","Audit log of system calls","every call recorded")
box(x,ys[2],w,62,"amber","Provenance graph + tags","who did what; SLEUTH: 79 h of logs in 14 s")
box(x,ys[3],w,62,"teal","Small attack-stage graph","HOLMES: about 1,875× fewer edges")
box(x,ys[4],w,62,"coral","Alarm to an analyst, later","after the fact")
for i in range(4): arr(x+w/2,ys[i]+62,x+w/2,ys[i+1]-2)
chip(x,600,w,"sees the whole machine over time",True); chip(x,640,w,"cannot stop anything",False)
txt(cols[0]+cw/2,705,"Finds attack stages across many programs,",12); txt(cols[0]+cw/2,723,"but only reports them; the action has already run.",12)
x=cols[1]+30
box(x,95,w,62,"gray","Program makes a system call","one call at a time")
box(x,190,w,62,"purple","Kernel hook / filter","cheap check on every call")
arr(x+w/2,157,x+w/2,188)
box(x,295,w/2-8,56,"green","Most pass","no delay"); box(x+w/2+8,295,w/2-8,56,"amber","A few held","caller paused")
arr(x+w/2-60,252,x+w/4,293); arr(x+w/2+60,252,x+3*w/4,293)
box(x+w/2+8,390,w/2-8,62,"purple","Supervisor","decides")
arr(x+3*w/4,351,x+3*w/4,388)
box(x,490,w,62,"navy","Allow or deny, in time","before the call runs")
arr(x+3*w/4,452,x+3*w/4,488); arr(x+w/4,351,x+w/4,488)
chip(x,600,w,"stops it in time",True); chip(x,640,w,"sees one call, not the whole story",False)
txt(cols[1]+cw/2,705,"CamQuery: only the in-kernel version can block;",12); txt(cols[1]+cw/2,723,"outside the kernel it detects after the fact.",12)
x=cols[2]+30
box(x,95,w,62,"gray","Agents and sub-agents act","run, read, write, send, start helper")
box(x,190,w,62,"purple","Door guard (hook)","holds every action")
arr(x+w/2,157,x+w/2,188)
lw=128; rx=x+w-160
box(x,295,lw,62,"amber","Mapper + map","one map, all agents")
box(x,390,lw,62,"teal","Overseer","reads the whole map",dash=True)
box(x,485,lw,62,"teal","Briefing card","facts for unsure",dash=True)
arr(x+lw/2,357,x+lw/2,388); arr(x+lw/2,452,x+lw/2,483)
box(rx,295,160,252,"navy","","")
txt(rx+80,322,"Parliament",16,"#FFFFFF",True); txt(rx+80,341,"checks every action",12,"#DCE3F5")
for i,m in enumerate(["VAULT","EXECUTOR","CHANNEL","NAVIGATOR"]):
    o.append(f'<rect x="{rx+12}" y="{356+i*32}" width="136" height="26" rx="6" fill="#2C3A78"/>'); txt(rx+80,374+i*32,m,12,"#FFFFFF",True)
txt(rx+80,506,"Speaker:",12,"#DCE3F5",True); txt(rx+80,524,"allow · block · unsure",12,"#FFFFFF")
arr(x+w/2-60,252,x+lw/2,293); arr(x+w/2+60,252,rx+80,293)
arr(x+lw,516,rx-2,516,"#B45309","o"); txt(x+lw+16,506,"brief",11,"#B45309",True)
chip(x,600,w,"stops it in time",True); chip(x,640,w,"sees the whole agent team",True)
txt(cols[2]+cw/2,705,"Parliament: built.  Mapper: partly built.",12,"#C2410C",True); txt(cols[2]+cw/2,723,"Overseer and briefing card (dashed): planned.",12,"#C2410C",True)
txt(W/2,782,"Kavach sees agents, not programs: who started whom, each agent's task, and what passed between them.",13,"#14213D",True)
o.append('</svg>')
open('kavach-vs-os-security.svg','w').write("\n".join(o))
