"use strict";
const $=s=>document.querySelector(s);
const esc=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmt=t=>t?new Date(t).toLocaleString():"—";
const pill=(t,c="neutral")=>'<span class="pill '+c+'">'+esc(t)+'</span>';
const riskColor=n=>n>=65?"red":n>=30?"amber":"green";
const riskLabel=n=>n>=65?"High":n>=30?"Moderate":"Low";
const bar=n=>'<div class="bar"><span class="'+(n>=65?"high":n>=30?"mid":"")+'" style="width:'+Math.max(0,Math.min(100,n))+'%"></span></div>';
let W=null,view="overview",domain="bright-careers.test",selectedLink=0,busy=false,model="",noticeTimer=null;
const NAV=[["overview","▦","Overview"],["complaints","▤","Complaints"],["patrol","◎","Web patrol"],["links","⌘","Case correlation"],["evidence","◈","Evidence vault"],["monitor","◷","Monitoring"],["settings","⚙","Settings & audit"]];
const isInvest=()=>W?.user.role==="Investigator";
const latest=d=>W.scans.find(s=>s.domain===d);
const head=(eyebrow,title,sub,action="")=>'<div class="page-title"><div><div class="eyebrow">'+eyebrow+'</div><h1>'+title+'</h1><p class="subtle">'+sub+'</p></div>'+action+'</div>';
const panel=(title,content,action="")=>'<section class="panel"><div class="panel-title"><h2>'+title+'</h2>'+action+'</div>'+content+'</section>';
const empty=txt=>'<div class="empty">'+txt+'</div>';
const download=(url,label)=>'<a href="'+url+'" download><button type="button">'+label+'</button></a>';
const btn=(label,act,data="",cls="")=>'<button class="'+cls+'" data-act="'+act+'" data-value="'+esc(data)+'">'+label+'</button>';
async function api(path,opts={}){
 const r=await fetch("/api"+path,{...opts,headers:{...(opts.body instanceof FormData?{}:{"Content-Type":"application/json"}),...opts.headers}});
 let j;try{j=await r.json()}catch{j={detail:"Unexpected server response"}}
 if(!r.ok)throw Error(typeof j.detail==="string"?j.detail:JSON.stringify(j.detail));return j;
}
function toast(s,error=false){const el=$("#toast");el.textContent=s;el.className="toast"+(error?" error":"");clearTimeout(noticeTimer);noticeTimer=setTimeout(()=>el.classList.add("hidden"),5000)}
async function refresh(renderNow=true){W=await api("/workspace");if(renderNow)render()}
async function post(p,d,success){busy=true;try{const r=await api(p,{method:"POST",body:JSON.stringify(d)});await refresh();if(success)toast(success);return r}catch(e){toast(e.message,true);return null}finally{busy=false}}
function showShell(){ $("#login").classList.add("hidden");$("#shell").classList.remove("hidden");render()}
function render(){if(!W)return;$("#userName").textContent=W.user.role;$("#crumb").textContent=NAV.find(n=>n[0]===view)[2];$("#nav").innerHTML=NAV.map(n=>'<button data-nav="'+n[0]+'" class="'+(view===n[0]?"active":"")+'"><span class="nav-icon">'+n[1]+'</span>'+n[2]+(n[0]==="monitor"&&W.alerts.some(a=>!a.ack)?'<span class="pill amber">'+W.alerts.filter(a=>!a.ack).length+'</span>':"")+'</button>').join("");
 $("#content").innerHTML=({overview,complaints,patrol,correlation,evidence,monitor,settings})[view==="links"?"correlation":view]();
}
function overview(){
 const strong=W.links.filter(l=>l.decision?.status!=="Rejected"&&l.score>=65), alerts=W.alerts.filter(a=>!a.ack);
 const kpis=[["Complaints",W.complaints.length,"Imported / synthetic rows","▤"],["Website captures",W.scans.length,"Actual local observations","◎"],["Strong candidate links",strong.length,"Not identity or guilt proof","⌘"],["Unreviewed alerts",alerts.length,"Payment identity changes","◷"]];
 return head("Investigation workspace","Overview","Prioritise cases, investigate websites and preserve the evidence trail.",btn("Start investigation →","nav","patrol","primary"))+
 '<div class="hero"><div><div class="eyebrow">NOVALSIS DEMO · PAYMENT IDENTITY WATCH</div><h2>One complaint. Multiple clues. A traceable story.</h2><p>Inspect a fictional recruitment site, decode its payment QR, revisit after a change, and verify the signed evidence bundle offline.</p><div class="workflow"><span class="step">Complaint intake</span><span class="arrow">→</span><span class="step">Bounded planner</span><span class="arrow">→</span><span class="step">Evidence &amp; links</span></div></div>'+btn("Open demo case","demo","","primary")+'</div>'+
 '<div class="kpis">'+kpis.map(k=>'<div class="kpi"><div class="label">'+k[0]+'<span>'+k[3]+'</span></div><div class="number">'+k[1]+'</div><div class="caption">'+k[2]+'</div></div>').join("")+'</div>'+
 '<div class="grid2">'+panel("Patrol queue",domainTable(5),btn("View all","nav","patrol","ghost"))+panel("Recent activity",W.audit.length?W.audit.slice(0,6).map(a=>'<div class="list-item"><div class="feature-icon">↳</div><div class="grow"><div class="name">'+esc(a.event)+'</div><div class="small muted">'+esc(a.actor)+' · '+fmt(a.created)+'</div></div></div>').join(""):empty("No activity yet"))+'</div>'+
 '<div class="grid3">'+[["01","Adaptive investigation","A bounded planner selects approved checks from observed context. Local Ollama is optional; rules fallback is always labelled."],["02","Explainable correlation","Separate direct reports, observed payments and inferred links. Shared identifiers add zero weight."],["03","Tamper-evident export","Signed manifest + SHA-256, with offline verification using a separately trusted key."]].map(x=>panel(x[1],'<div class="feature-icon">'+x[0]+'</div><p class="subtle spaced">'+x[2]+'</p>')).join("")+'</div>';
}
function domainTable(limit=99){return '<div class="table-wrap"><table><thead><tr><th>Domain</th><th>Website risk</th><th>Status</th><th></th></tr></thead><tbody>'+W.domains.slice(0,limit).map(d=>{const s=latest(d.domain);return '<tr><td><span class="name">'+esc(d.domain)+'</span><div class="small muted">'+(d.monitor?"Monitoring enabled":"Training fixture")+'</div></td><td>'+(s?pill(s.risk+" / 100",riskColor(s.risk))+bar(s.risk):pill("Not scanned"))+'</td><td>'+esc(s?s.status:"Pending")+'</td><td>'+btn("Inspect","open-domain",d.domain,"table-btn")+'</td></tr>'}).join("")+'</tbody></table></div>'}
function complaints(){
 return head("Intake","Complaint intelligence","Import NCRP-shaped CSV or XLSX. All seeded records are fictional.",'<div class="actions">'+download("/api/export/csv","CSV export")+download("/api/export/xlsx","XLSX export")+'</div>')+
 (isInvest()?panel("Import complaint spreadsheet",'<form id="importForm" class="form-row"><label>CSV / XLSX (synthetic records only)<input type="file" id="upload" accept=".csv,.xlsx" required></label><button class="primary">Import & extract</button></form><p class="subtle spaced">Recognised fields: Complaint ID, Crime Additional Information, Suspect Details, Date, Location, Language.</p>'):"")+
 panel("Complaint records · "+W.complaints.length,'<div class="table-wrap"><table><thead><tr><th>Complaint ID</th><th>District / date</th><th>Language</th><th>Extracted clues</th><th></th></tr></thead><tbody>'+W.complaints.map(c=>'<tr><td class="name">'+esc(c.id)+'</td><td>'+esc(c.location)+'<div class="small muted">'+esc(c.date)+'</div></td><td>'+esc(c.language)+'</td><td><div class="tag-list">'+c.entities.slice(0,3).map(e=>pill(e.type)).join("")+(c.entities.length>3?pill("+"+(c.entities.length-3)):"")+'</div></td><td>'+btn("View source","complaint",c.id,"table-btn")+'</td></tr>').join("")+'</tbody></table></div>');
}
function caseRefs(row){
 const cases=row.related||[];
 return cases.length?'<div class="case-refs">'+cases.map(c=>btn(c.id+" · "+c.matches.join(", "),"complaint",c.id,"table-btn")).join("")+'</div>':"";
}
function traceStep(a){
 if(!a.evidence)return "";
 const fields=Object.entries(a.evidence).map(([k,v])=>'<div><b>'+esc(k.replaceAll("_"," "))+'</b> · '+esc(v)+'</div>').join("");
 return '<details class="trace"><summary>Evidence used</summary>'+fields+'</details><div class="small muted spaced">Next · '+esc(a.next.replaceAll("_"," "))+'</div>';
}
function reviewControls(link,index){
 const d=link.decision;
 return '<div class="actions">'+pill(d?d.status+" · "+d.actor+" · "+fmt(d.created):"Pending review")+
 (isInvest()?btn("Confirm link","confirm-link",index,"primary")+btn("Reject link","reject-link",index):"")+'</div>';
}
function bundleLink(s){
 return s.sealed?btn("Signed ZIP","bundle",s.id,"table-btn"):pill("Legacy · revisit to seal","amber");
}
function scores(s){return (s.partial?'<p class="notice">Incomplete observation · action budget exhausted.</p>':'')+'<p class="subtle">Synthetic observations and reported clues · scores capped at 100. A low score can reflect missing evidence. Scores do not establish guilt.</p>'+'<div class="score-grid">'+[["Website risk",s.risk,s.risk_reasons],["Payment risk",s.payment_risk,s.payment_reasons]].map(x=>'<div class="details"><div class="split"><span class="muted">'+x[0]+'</span>'+pill(riskLabel(x[1]),riskColor(x[1]))+'</div><div class="risk-value">'+x[1]+'<span class="small muted"> / 100</span></div>'+bar(x[1])+'<div class="section">'+(x[2].map(r=>'<div class="split small"><span>'+esc(r.reason)+'</span><b>'+(r.points>0?'+':'')+r.points+'</b></div>').join("")||'<p class="small muted">No triggered criteria.</p>')+'</div></div>').join("")+'</div>'}
function patrol(){
 const s=latest(domain), d=W.domains.find(x=>x.domain===domain);
 let h=head("Controlled web patrol","Website investigation","Approve a bundled .test target. Investigations use synthetic data. The separate live homepage check makes an external request.");
 h+=panel("Investigation target",'<div class="form-row"><label>Approved training domain<select id="domain">'+W.domains.map(x=>'<option '+(x.domain===domain?"selected":"")+'>'+esc(x.domain)+'</option>').join("")+'</select></label><label>Planner mode<select id="planner"><option value="" '+(!model?"selected":"")+'>Rules fallback (default)</option><option value="llama3.2:latest" '+(model==="llama3.2:latest"?"selected":"")+'>Local Ollama - Llama 3.2</option><option value="qwen2.5:1.5b" '+(model==="qwen2.5:1.5b"?"selected":"")+'>Local Ollama - Qwen 1.5B</option></select></label>'+ (isInvest()?btn("Run investigation","scan","","primary"):"")+'</div><p class="subtle spaced">Up to seven checks. An optional local model can select up to two next steps using fixture observations. Missing Ollama automatically falls back to rules.</p><div class="actions">'+(isInvest()&&["bright-careers.test","career-verify.test"].includes(domain)?btn("Simulate payment change","rotate"):"")+(isInvest()?btn(d.monitor?"Stop monitoring":"Monitor every 60s","monitor-toggle"):"")+pill("Fixture revision "+(d.version+1),"neutral")+pill(d.review)+'</div><div id="scanProgress"></div>');
 if(isInvest())h+=panel("Live public homepage",'<p class="subtle">External HTTPS request to an approved domain. Status and title are logged separately from training evidence.</p><div class="form-row"><label>Approved domain<input id="publicDomain" value="example.org"></label>'+btn("Check homepage","public-page")+'</div><p role="status" id="publicResult"></p>');

 if(!s)return h+panel("Investigation output",empty("Run an investigation to capture the page, decode a payment QR and inspect results."))+panel("Training patrol queue",domainTable());
 h+='<div class="grid2"><div>'+panel("Captured website",s.screenshot?'<img class="evidence-img" alt="Captured fictional training website" src="/api/capture/'+s.id+'/screenshot.png">':(s.preview?'<img class="evidence-img" alt="Generated fixture preview, not screenshot" src="/api/capture/'+s.id+'/fixture-preview.png">':'')+'<div class="notice">Screenshot unavailable. Generated fixture preview is not a screenshot. Install Playwright Chromium.</div>',pill("HTTP "+s.status,s.status===200?"green":"amber"))+panel("Risk and classification",scores(s)+'<p class="subtle spaced">Displayed payment methods: '+esc((s.payment_methods||[]).join(', ')||'None observed')+'</p><div class="details spaced"><span class="muted">Suggested category</span><h3>'+esc(s.category)+'</h3><p class="subtle">'+esc(s.category_reason)+'</p></div>')+panel("Fixture intelligence",'<div class="notice">'+esc(s.intelligence.source)+'</div><div class="table-wrap"><table>'+Object.entries(s.intelligence).filter(([k])=>k!=="source").map(([k,v])=>'<tr><td class="muted">'+esc(k.replaceAll("_"," "))+'</td><td>'+esc(Array.isArray(v)?v.join(" → "):v)+'</td></tr>').join("")+'</table></div>')+'</div><div>'+
 panel("Investigation decisions",s.actions.map((a,i)=>'<div class="list-item"><div class="feature-icon">'+String(i+1).padStart(2,"0")+'</div><div class="grow"><div class="name">'+esc(a.action.replaceAll("_"," "))+'</div><div class="small muted">'+esc(a.reason)+'</div><div class="spaced small">'+esc(a.result)+'</div>'+traceStep(a)+pill(a.mode,a.mode==="Local Ollama"?"green":"neutral")+'</div></div>').join(""),pill(s.mode,s.mode.startsWith("Local")?"green":"neutral"))+
 panel("Payment identity timeline",timeline(domain))+panel("Evidence & review",'<div class="actions">'+bundleLink(s)+download("/api/notice/"+encodeURIComponent(domain),"Draft review worksheet")+'</div><p class="subtle spaced">Capture ID: <span class="mono">'+s.id+'</span></p><p class="subtle">Draft is for training only. No enforcement action is performed.</p>'+(W.user.role==="Reviewer"?'<label>Reviewer decision<select id="reviewStatus">'+["Pending review","Reviewed lead","Dismissed","Draft requested"].map(v=>'<option '+(v===d.review?"selected":"")+'>'+v+'</option>').join("")+'</select></label>'+btn("Save review","review","","primary"):"<p class='small muted'>Switch to reviewer account to record a review decision.</p>"))+'</div></div>';
 return h;
}
function timeline(d){const ss=W.scans.filter(s=>s.domain===d).slice().reverse();return ss.length?'<div class="timeline">'+ss.map(s=>'<div class="event '+(s.changed?"changed":"")+'"><div class="small muted">'+fmt(s.created)+' · '+esc(d)+'</div>'+caseRefs(s)+'<h3>'+(s.changed?esc(s.previous_payments.join(", "))+" → ":"")+esc(s.payments.map(p=>p.value).join(", ")||"No payment observed")+'</h3>'+pill(s.changed?"Identity changed":"Observation",s.changed?"amber":"green")+'<div class="small muted spaced">'+esc(s.payments.map(p=>p.method+" · "+p.decoder).join(", ")||"No extractable payment")+'</div></div>').join("")+'</div>':empty("No observations yet")}
function correlation(){
 const L=W.links;const strong=L.filter(l=>l.decision?.status!=="Rejected"&&l.score>=65);const n=W.complaints.slice(0,8);const positions={};n.forEach((c,i)=>{const a=(i/n.length)*Math.PI*2-Math.PI/2;positions[c.id]={x:300+190*Math.cos(a),y:160+110*Math.sin(a)}});
 const svg='<div class="graph-box"><svg viewBox="0 0 600 320" role="img" aria-label="Complaint relationship graph">'+L.filter(l=>l.decision?.status!=="Rejected"&&positions[l.a]&&positions[l.b]).map(l=>'<line class="'+(l.score>=65?"strong":l.score>=30?"medium":"weak")+'" x1="'+positions[l.a].x+'" y1="'+positions[l.a].y+'" x2="'+positions[l.b].x+'" y2="'+positions[l.b].y+'"/>').join("")+n.map(c=>'<g><rect class="node" x="'+(positions[c.id].x-56)+'" y="'+(positions[c.id].y-17)+'" width="112" height="34" rx="8"/><text text-anchor="middle" x="'+positions[c.id].x+'" y="'+(positions[c.id].y+4)+'">'+esc(c.id.slice(0,18))+'</text></g>').join("")+'</svg></div>';
 return head("Explainable links","Case correlation","Candidate relationships require human review.")+(L.length>=2000?'<p class="notice">Demo limit reached. Only the first 2,000 matching pairs are scored and exported.</p>':"")+
 '<div class="grid2">'+panel("Complaint relationship graph",svg+'<div class="badge-row spaced">'+pill("Strong lead · "+strong.length,"green")+pill("Review lead · "+L.filter(l=>l.grade==="Review lead").length,"amber")+pill("Weak / excluded · "+L.filter(l=>l.grade==="Weak / excluded").length)+'</div><p class="subtle">Graph shows up to eight complaints; full candidate list below.</p>')+panel("How links are graded",'<div class="list-item"><div class="feature-icon">+</div><div><b>Reported exact match</b><p class="subtle">UPI or bank account: 65 points; domain: 35. These are heuristic weights, not probabilities.</p></div></div><div class="list-item"><div class="feature-icon">0</div><div><b>Shared / ambiguous identifiers</b><p class="subtle">Common helplines, gateways and suspect-uncertain context contribute zero.</p></div></div><div class="list-item"><div class="feature-icon">→</div><div><b>Observed website payment</b><p class="subtle">Historical site observations add limited weight. They do not establish who owns the payment identity.</p></div></div>')+'</div>'+
 panel("Candidate links",L.length?'<div class="table-wrap"><table><thead><tr><th>Complaint pair</th><th>Grade</th><th>Score</th><th></th></tr></thead><tbody>'+L.map((l,i)=>'<tr><td>'+esc(l.a)+' ↔ '+esc(l.b)+'</td><td>'+pill(l.grade,l.score>=65?"green":l.score>=30?"amber":"neutral")+'</td><td>'+l.score+bar(l.score)+'</td><td>'+pill(l.decision?.status||"Pending")+" "+btn("Explain link","link",i,"table-btn")+'</td></tr>').join("")+'</tbody></table></div>':empty("No shared clues found"));
}
function evidence(){
 return head("Verifiable records","Evidence vault","New observations are sealed at capture. Export checks the original seal. Verify using a public key obtained separately.")+
 '<div class="grid2">'+panel("Trusted public key",'<p class="subtle">Download the key before exporting evidence. Preserve its SHA-256 fingerprint independently.</p><div class="keyline spaced">'+esc(W.key_fingerprint)+'</div>'+download("/api/public-key","Download public key"))+panel("Independent integrity check",'<form id="verifyForm"><label>Evidence ZIP<input id="verifyZip" type="file" accept=".zip" required></label><label>Separately trusted public key (.pem)<input id="verifyKey" type="file" accept=".pem" required></label><button class="primary">Verify signature & hashes</button></form><div id="verifyResult" class="spaced"></div>')+'</div>'+
 panel("Capture records",W.scans.length?'<div class="table-wrap"><table><thead><tr><th>Domain / capture</th><th>Time</th><th>Artifact</th><th>Download</th></tr></thead><tbody>'+W.scans.map(s=>'<tr><td><b>'+esc(s.domain)+'</b><div class="small mono muted">'+s.id+'</div></td><td>'+fmt(s.created)+'</td><td>'+pill(s.screenshot?"Screenshot + HTML":"HTML only",s.screenshot?"green":"amber")+'</td><td>'+bundleLink(s)+'</td></tr>').join("")+'</tbody></table></div>':empty("Capture a training website to create evidence."))+'<div class="notice">Hashes and signatures detect changes since signing. They do not establish authenticity of the original capture or legal admissibility.</div>';
}
function monitor(){
 return head("Watchlist","Monitoring & alerts","Synthetic revisits compare identities, page text, status and redirect paths.")+
 '<div class="grid2">'+panel("Monitoring queue",'<div class="table-wrap"><table><thead><tr><th>Domain</th><th>State</th><th>Interval</th><th></th></tr></thead><tbody>'+W.domains.map(d=>'<tr><td>'+esc(d.domain)+'</td><td>'+pill(d.monitor?"Enabled":"Paused",d.monitor?"green":"neutral")+'</td><td>'+d.interval+'s</td><td>'+btn("Open","open-domain",d.domain,"table-btn")+'</td></tr>').join("")+'</tbody></table></div>')+panel("Change alerts",W.alerts.length?W.alerts.map(a=>'<div class="list-item"><div class="feature-icon">!</div><div class="grow"><b>'+esc(a.domain)+'</b><div class="small muted">'+fmt(a.created)+'</div><p>'+esc(a.message)+'</p>'+pill(a.severity||'Legacy',a.severity==='High'?'red':'amber')+'<p class="small muted">'+esc(a.reason||'Historical fixture change')+'</p>'+caseRefs(a)+(a.ack?pill("Acknowledged","green"):btn("Acknowledge","ack",a.id,"table-btn"))+'</div></div>').join(""):empty("No changes detected. Capture a site, simulate a payment change, then revisit."))+'</div>';
}
function settings(){
 return head("Workspace controls","Settings & audit","Weights are configurable heuristics. Reviewers cannot change them.")+
 '<div class="grid2">'+panel("Risk scoring weights",'<form id="weightsForm">'+Object.entries(W.weights).map(([k,v])=>'<label>'+esc(k)+'<input name="'+k+'" type="number" min="0" max="100" value="'+v+'" '+(!isInvest()?"disabled":"")+'></label>').join("")+(isInvest()?'<button class="primary">Save weights</button>':"")+'</form><p class="subtle spaced">New weights apply to subsequent captures.</p>')+panel("Local deployment",'<div class="details"><b>Data store</b><p class="subtle">SQLite on this machine; no cloud APIs.</p><b>Local model</b><p class="subtle">Optional Ollama HTTP loopback endpoint. Only bounded action selection; rules fallback when unavailable.</p><b>Access roles</b><p class="subtle">Investigator: import, patrol and configure. Reviewer: inspect and record review decisions.</p><b>Data boundary</b><p class="subtle">Training data only; all website routes are blocked in the capture browser. Domain intelligence is simulated.</p></div>')+'</div>'+panel("Recent audit events",'<div class="table-wrap"><table><thead><tr><th>Time</th><th>Actor</th><th>Event</th></tr></thead><tbody>'+W.audit.map(a=>'<tr><td>'+fmt(a.created)+'</td><td>'+esc(a.actor)+'</td><td>'+esc(a.event)+'</td></tr>').join("")+'</tbody></table></div>');
}
function modal(title,body){$("#modalBody").innerHTML='<button class="close" data-act="close">Close ×</button><h2>'+esc(title)+'</h2><div class="section">'+body+'</div>';$("#modal").classList.remove("hidden")}
function goto(v){view=v;render();window.scrollTo({top:0,behavior:"instant"})}
document.addEventListener("click",async e=>{
 const nav=e.target.closest("[data-nav]");if(nav){goto(nav.dataset.nav);return}
 const b=e.target.closest("[data-act]");if(!b)return;const a=b.dataset.act,v=b.dataset.value||"";
 if(a==="close"){$("#modal").classList.add("hidden");return}
 if(a==="nav"){goto(v);return}if(a==="demo"){domain="bright-careers.test";goto("patrol");return}if(a==="open-domain"){domain=v;goto("patrol");return}
 if(a==="complaint"){const c=W.complaints.find(x=>x.id===v);modal(c.id,'<div class="details"><b>Crime Additional Information</b><p>'+esc(c.text)+'</p><b>Suspect Details</b><p>'+esc(c.suspect||"Not provided")+'</p></div><h3 class="section">Source-linked identifiers</h3>'+c.entities.map(e=>'<div class="list-item"><div class="grow">'+pill(e.provenance+" · "+e.confidence,"neutral")+' '+pill(e.type)+' <b class="mono">'+esc(e.value)+'</b><div class="small muted">'+esc(e.field)+' · offsets '+e.span.join("–")+' · '+esc(e.role)+'</div><p class="subtle">'+esc(e.excerpt)+'</p></div></div>').join(""));return}
 if(a==="link"){const l=W.links[+v];modal(l.a+" ↔ "+l.b,pill(l.grade,l.score>=65?"green":"neutral")+' <b>'+l.score+'/100</b><p class="subtle">Heuristic candidate link. It does not identify a person or establish guilt. Total capped at 100.</p>'+reviewControls(l,v)+l.evidence.map(x=>'<div class="details spaced"><b>'+esc(x.type)+' · '+esc(x.value)+'</b><div class="split"><span>'+esc(x.why)+'</span><b>+'+x.weight+'</b></div>'+x.sources.map(y=>'<p class="small muted">'+esc(y.complaint)+' / '+esc(y.field)+': '+esc(y.excerpt)+'</p>').join("")+'</div>').join(""));return}
 if(busy)return;
 if(a==="confirm-link"||a==="reject-link"){
  const link=W.links[Number(v)];
  const status=a==="confirm-link"?"Confirmed":"Rejected";
  if(await post("/links/review",{a:link.a,b:link.b,status},"Link review saved"))$("#modal").classList.add("hidden");
  return
 }
 if(a==="bundle"){
  try{
   const response=await fetch("/api/bundle/"+v);
   if(!response.ok)throw Error((await response.json()).detail);
   const anchor=document.createElement("a");
   anchor.href=URL.createObjectURL(await response.blob());
   anchor.download="evidence-"+v+".zip";
   anchor.click();
   setTimeout(()=>URL.revokeObjectURL(anchor.href),30000);
  }catch(err){toast(err.message,true)}
  return
 }
 if(a==="public-page"){
  const out=$("#publicResult");b.disabled=true;out.textContent="Checking HTTPS...";
  try{
   const r=await api("/public-page",{method:"POST",body:JSON.stringify({domain:$("#publicDomain").value.trim().toLowerCase()})});
   out.textContent=[r.url,"HTTP "+r.status,r.type,r.title||"No title",fmt(r.observed)].join(" | ");
  }catch(err){out.textContent=err.message}finally{b.disabled=false}
  return
 }
 if(a==="scan"){b.disabled=true;$("#scanProgress").innerHTML='<div class="progress-banner"><span class="spinner"></span> Investigating fixture, capturing and extracting…</div>';const r=await post("/investigate",{domain,model},"Investigation completed");if(!r){b.disabled=false;$("#scanProgress").innerHTML=""}return}
 if(a==="rotate"){await post("/rotate",{domain},"Synthetic payment changed. Revisit to detect it.");return}
 if(a==="monitor-toggle"){const d=W.domains.find(x=>x.domain===domain);await post("/monitor",{domain,enabled:!d.monitor,interval:60},"Monitoring updated");return}
 if(a==="ack"){await post("/alerts/"+v+"/ack",{},"Alert acknowledged");return}
 if(a==="review"){await post("/review",{domain,status:$("#reviewStatus").value},"Review saved");return}
});
document.addEventListener("change",e=>{if(e.target.closest("#verifyForm"))$("#verifyResult").textContent="";if(e.target.id==="domain"){domain=e.target.value;render()}if(e.target.id==="planner"){model=e.target.value}});
document.addEventListener("submit",async e=>{
 e.preventDefault();const f=e.target;
 if(f.id==="loginForm"){try{await api("/login",{method:"POST",body:JSON.stringify({username:$("#username").value,password:$("#password").value})});await refresh(false);showShell()}catch(e){$("#loginError").textContent=e.message}return}
 if(f.id==="importForm"){const fd=new FormData();fd.append("file",$("#upload").files[0]);try{const r=await api("/import",{method:"POST",body:fd});await refresh();toast("Imported "+r.imported+" · skipped "+r.skipped+" · failed "+r.failed+(r.failed?" · rows "+r.failed_rows.join(", "):""),!!r.failed)}catch(e){toast(e.message,true)}return}
 if(f.id==="verifyForm"){const result=$("#verifyResult");f.querySelectorAll("input,button").forEach(el=>el.disabled=true);result.textContent="Checking signature and files…";const fd=new FormData();fd.append("bundle",$("#verifyZip").files[0]);fd.append("key",$("#verifyKey").files[0]);try{const r=await api("/verify",{method:"POST",body:fd});result.innerHTML=pill(r.ok?"PASS · Verified":"FAIL · Integrity issue",r.ok?"green":"red")+(r.errors.length?'<ul>'+r.errors.map(x=>'<li>'+esc(x)+'</li>').join("")+'</ul>':'<p class="subtle">Signature and all file hashes match the workspace key.</p>')}catch(e){result.textContent="Verification incomplete. "+e.message}finally{f.querySelectorAll("input,button").forEach(el=>el.disabled=false)}return}
 if(f.id==="weightsForm"){const d={};new FormData(f).forEach((v,k)=>d[k]=Number(v));await post("/weights",d,"Weights saved");return}
});
$("#logout").addEventListener("click",async()=>{await api("/logout",{method:"POST",body:"{}"});W=null;$("#password").value="";$("#content").replaceChildren();$("#modalBody").replaceChildren();$("#shell").classList.add("hidden");$("#login").classList.remove("hidden");view="overview"});
document.addEventListener("keydown",e=>{if(e.key==="Escape")$("#modal").classList.add("hidden")});
(async()=>{try{await refresh(false);showShell()}catch{}})();
setInterval(async()=>{if(W&&!busy&&["overview","monitor"].includes(view)&&$("#modal").classList.contains("hidden")){try{await refresh()}catch{}}},10000);
