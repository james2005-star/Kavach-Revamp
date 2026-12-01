W,H=1300,1000
left=[("VAULT","secrets",53,"#1F2A5C"),("EXECUTOR","commands",63,"#2C3A78"),("NAVIGATOR","fits the task",12,"#3F4E91"),("CHANNEL","data leaving",7,"#5262A6"),("Any minister","shared rule",1,"#7180B8"),("EXECUTOR (off by default)","agent config, supply chain",9,"#B45309")]
right=[("MITRE ATT&CK v20.1","attack techniques",72,"#C2410C"),("Sigma rules","shared detection rules",53,"#0F6E56"),("gitleaks","secret formats",22,"#534AB7"),("CWE","official weaknesses",17,"#854F0B"),("Atomic Red Team","attack tests",11,"#993C1D"),("MITRE ATLAS","AI attack techniques",9,"#9A3412"),("Official docs","agent + package-manager docs",22,"#475569"),("CVE / OpenSSF","advisories",2,"#64748B")]
E=[("VAULT","MITRE ATT&CK v20.1",23),("VAULT","gitleaks",22),("VAULT","Sigma rules",10),("VAULT","Atomic Red Team",9),
("EXECUTOR","Sigma rules",38),("EXECUTOR","MITRE ATT&CK v20.1",34),("EXECUTOR","CWE",6),("EXECUTOR","Atomic Red Team",2),("EXECUTOR","MITRE ATLAS",1),
("NAVIGATOR","CWE",8),("NAVIGATOR","MITRE ATT&CK v20.1",4),("NAVIGATOR","MITRE ATLAS",1),("NAVIGATOR","Sigma rules",1),
("CHANNEL","MITRE ATT&CK v20.1",6),("CHANNEL","MITRE ATLAS",2),("CHANNEL","CWE",2),("Any minister","CWE",1),
("EXECUTOR (off by default)","Official docs",22),("EXECUTOR (off by default)","MITRE ATT&CK v20.1",5),("EXECUTOR (off by default)","MITRE ATLAS",5),("EXECUTOR (off by default)","Sigma rules",4),("EXECUTOR (off by default)","CVE / OpenSSF",2)]
o=[f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}"><rect width="{W}" height="{H}" fill="#fff"/><style>text{{font-family:Helvetica,Arial,sans-serif}}</style>']
def t(x,y,s,sz=14,c="#14213D",b=False,a="start"):
    bw=' font-weight="bold"' if b else ''
    o.append(f'<text x="{x}" y="{y}" font-size="{sz}" fill="{c}" text-anchor="{a}"{bw}>{str(s).replace("&","&amp;")}</text>')
t(W/2,40,"Kavach rule registry: which minister's rules come from which public source",22,"#14213D",True,"middle")
t(W/2,66,"216 rules in the registry: 136 active, 9 off by default, 71 retired (no verifiable source). Line width = number of rule-to-source links.",13,"#6B7584",False,"middle")
t(60,100,"MINISTERS (live rules)",12,"#6B7584",True); t(W-60,100,"PUBLIC SOURCES (links)",12,"#6B7584",True,"end")
def place(items,x,w,top=115,gap=14,scale=4.2):
    pos={};y=top
    for n,s,v,c in items:
        h=max(44,v*scale); pos[n]=(x,y,w,h,c,v); y+=h+gap
    return pos
L=place(left,60,300); R=place(right,W-360,300,scale=2.55)
used={k:0 for k in list(L)+list(R)}
for n,(x,y,w,h,c,v) in list(L.items())+list(R.items()):
    o.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="10" fill="{c}"/>')
for a,b,v in sorted(E,key=lambda e:list(R).index(e[1])):
    xa,ya,wa,ha,ca,va=L[a]; xb,yb,wb,hb,cb,vb=R[b]
    la=sum(e[2] for e in E if e[0]==a); lb=sum(e[2] for e in E if e[1]==b)
    tha=ha*v/la; thb=hb*v/lb
    y1=ya+used[a]+tha/2; y2=yb+used[b]+thb/2; used[a]+=tha; used[b]+=thb
    sw=max(1.5,min(tha,thb)); x1=xa+wa; x2=xb; mx=(x1+x2)/2
    o.append(f'<path d="M{x1},{y1} C{mx},{y1} {mx},{y2} {x2},{y2}" stroke="{ca}" stroke-opacity="0.28" stroke-width="{sw}" fill="none"/>')
for n,(x,y,w,h,c,v) in L.items():
    s=[i for i in left if i[0]==n][0][1]
    t(x+14,y+h/2-2,f"{n}",16,"#FFFFFF",True); t(x+14,y+h/2+16,f"{s} · {v} rule{'s' if v!=1 else ''}",12,"#E5E9F5")
for n,(x,y,w,h,c,v) in R.items():
    s=[i for i in right if i[0]==n][0][1]
    t(x+w-14,y+h/2-2,n,15,"#FFFFFF",True,"end"); t(x+w-14,y+h/2+15,f"{s} · {v}",12,"#F1F5F9",False,"end")
o.append(f'<rect x="60" y="{H-62}" width="{W-120}" height="44" rx="10" fill="#FDEBD3"/>')
t(W/2,H-34,"Every live rule cites at least one item checked against the official file on disk. A test rejects ids that do not exist. Retired rules are not drawn.",13,"#14213D",False,"middle")
o.append('</svg>'); open('/Users/ishani/Desktop/Kavach-Revamp/docs/figures/registry-sources-graph.svg','w').write("\n".join(o))
