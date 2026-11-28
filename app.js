/* ---------- 결정표 ---------- */
const RULES={
R1:{c:"모든 출발지가 정책 예외 대역",v:"오탐",need:2,ex:"출발지가 정책의 예외 대역에 속하므로 임계치와 무관하게 정상 트래픽으로 본다.",
kw:[["예외 대역",/예외|허용\s*목록|화이트리스트|신뢰/],["출발지",/출발지|IP|대역/],["정상/오탐",/정상|오탐|공격이 아/]]},
R2:{c:"합산 pps가 임계치 미만",v:"오탐",need:2,ex:"합산 pps가 임계치에 미치지 못해 탐지 조건을 충족하지 않는다.",
kw:[["임계치",/임계치|임계값/],["미만",/미만|이하|넘지|초과하지|못/],["pps",/pps|합산|트래픽/i]]},
R3:{c:"임계치 초과 + 다수 출발지",v:"정탐",need:3,ex:"합산 pps가 임계치를 넘고 출발지가 다수이므로 분산 공격(DDoS)이다.",
kw:[["임계치",/임계치|임계값/],["초과",/초과|넘/],["다수 출발지",/다수\s*출발지|여러\s*출발지|분산|DDoS|출발지가?\s*(많|다수|\d)/i],["응답 코드",/응답\s*코드|\b[2-5]\d\d\b|[45]xx/i]]},
R4:{c:"임계치 초과 + 단일(소수) 출발지 + 오류 응답 다수",v:"정탐",need:3,ex:"임계치를 넘는 요청이 같은 출발지에서 반복되고 응답 코드가 4xx/5xx 오류라 비정상 시도이다.",
kw:[["임계치",/임계치|임계값/],["초과",/초과|넘/],["응답 코드/오류",/응답\s*코드|\b[45]\d\d\b|[45]xx|오류|실패/],["단일·반복",/단일|반복|동일|한\s*출발지|같은\s*출발지/]]},
R5:{c:"임계치 초과 + 단일(소수) 출발지 + 정상 응답",v:"오탐",need:3,ex:"임계치를 넘지만 출발지가 단일하고 응답 코드가 200대 정상이라 대량 정상 요청(크롤러·백업 등)으로 본다.",
kw:[["임계치",/임계치|임계값/],["초과",/초과|넘/],["단일 출발지",/단일|한\s*출발지|같은\s*출발지|다수\s*출발지.{0,6}(아니|없|미)|분산.{0,6}(아니|없|미)/],["정상 응답",/\b[23]\d\d\b|정상\s*응답|응답\s*코드/]]}};
function decide(sc){const p=sc.pol,r=sc.rows;
const f={trusted:r.every(x=>p.exempt.some(e=>x.src.startsWith(e))),sum:r.reduce((a,x)=>a+x.pps,0),srcs:new Set(r.map(x=>x.src)).size,err:r.filter(x=>x.code>=400).length*2>r.length};
f.over=f.sum>=p.thr;f.multi=f.srcs>=p.multi;
const id=f.trusted?"R1":!f.over?"R2":f.multi?"R3":f.err?"R4":"R5";
return{id,verdict:RULES[id].v,f}}
function judge(sc,pick,text){
const d=decide(sc),R=RULES[d.id],hits=R.kw.map(([l,re])=>[l,re.test(text)]),n=hits.filter(h=>h[1]).length;
const vOk=pick===d.verdict,kwOk=n>=R.need;
return{d,R,hits,n,vOk,kwOk,ok:vOk&&kwOk}}
/* ---------- 시나리오 생성기 ---------- */
function rng(s){return()=>{s|=0;s=s+0x6D2B79F5|0;let t=Math.imul(s^s>>>15,1|s);t=t+Math.imul(t^t>>>7,61|t)^t;return((t^t>>>14)>>>0)/4294967296}}
const TY=[["HTTP Flood","HTTP GET Flood 임계치 탐지"],["SYN Flood","TCP SYN Flood 임계치 탐지"],["UDP Flood","UDP Flood 임계치 탐지"],["Brute Force","로그인 반복 시도 임계치 탐지"],["Slowloris","느린 HTTP 요청 임계치 탐지"]];
function gen(n,seed){
const R=rng(seed),pick=a=>a[R()*a.length|0],int=(a,b)=>a+(R()*(b-a+1)|0),f=(a,b)=>a+R()*(b-a),p2=x=>String(x).padStart(2,"0");
const ext=()=>`${pick([45,103,121,175,211])}.${int(1,254)}.${int(1,254)}.${int(1,254)}`;
const out=[];
for(let k=0;k<n;k++){
const want="R"+(k%5+1),pol={thr:pick([3000,5000,8000,10000]),multi:pick([5,8,10]),win:10,exempt:["10.10.0.","192.168.50."]};
const ty=pick(TY),dst=`172.16.1.${int(10,60)}:${pick([80,443,8080])}`;
let m,srcs,total,codes,acts=["Block","Alert"];
if(want=="R1"){m=int(2,4);srcs=Array.from({length:m},()=>pick(pol.exempt)+int(2,250));total=pol.thr*f(.6,2);codes=[200,200,304];acts=["Allow","Alert"]}
else if(want=="R2"){m=int(2,6);srcs=Array.from({length:m},ext);total=pol.thr*f(.1,.8);codes=[200,200,304,404]}
else if(want=="R3"){m=pol.multi+int(0,2);srcs=Array.from({length:m},ext);total=pol.thr*f(1.1,2.5);codes=[503,502,504,200]}
else{m=int(3,5);const e=ext();srcs=Array(m).fill(e);total=pol.thr*f(1.1,2.5);codes=want=="R4"?[401,403,503,500]:[200,200,304]}
const w=srcs.map(()=>f(.7,1.3)),ws=w.reduce((a,b)=>a+b,0);
let sec=int(0,50),min=int(0,50);const hh=int(8,22),day=int(10,27);
const rows=srcs.map((s,i)=>{sec+=int(0,2);return{t:`2026-11-${p2(day)} ${p2(hh)}:${p2(min)}:${p2(Math.min(sec,59))}`,type:ty[0],src:s,dst,name:ty[1],pps:Math.round(total*w[i]/ws),code:pick(codes),act:pick(acts)}});
const sc={pol,rows,want,src:"생성"};out.push(sc)}
for(let i=out.length-1;i>0;i--){const j=R()*(i+1)|0;[out[i],out[j]]=[out[j],out[i]]}
out.forEach((s,i)=>s.id=i+1);return out}
const GEN=gen(100,20261128),GEN_OK=GEN.filter(s=>decide(s).id===s.want).length;
let WAF=[];
/* ---------- 공용 ---------- */
const $=s=>document.querySelector(s),$$=s=>[...document.querySelectorAll(s)],V=$("#v");
const esc=s=>String(s).replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const shuf=a=>a.map(x=>[Math.random(),x]).sort((p,q)=>p[0]-q[0]).map(x=>x[1]);
const polTxt=p=>`<div class="pol"><b>탐지 정책</b> · 목적지 기준 ${p.win}초 합산 pps가 <b>${p.thr.toLocaleString()} 이상</b>이면 임계치 초과 · 서로 다른 출발지가 <b>${p.multi}개 이상</b>이면 다수 출발지 · 응답 코드 400 이상은 오류 · 예외 대역: ${esc(p.exempt.join(", "))}</div>`;
const tbl=rows=>`<div class="tw"><table><thead><tr><th>탐지 시간</th><th>공격 유형</th><th>출발지</th><th>목적지</th><th>탐지명</th><th>pps</th><th>응답 코드</th><th>action</th></tr></thead><tbody>${rows.map(r=>`<tr><td>${esc(r.t)}</td><td>${esc(r.type)}</td><td>${esc(r.src)}</td><td>${esc(r.dst)}</td><td>${esc(r.name)}</td><td>${r.pps}</td><td>${r.code}</td><td>${esc(r.act)}</td></tr>`).join("")}</tbody></table></div>`;
const dtTbl=()=>`<details><summary>결정표 보기</summary><div class="tw"><table class="dt"><thead><tr><th>규칙</th><th>조건 (위에서부터 적용)</th><th>판정</th></tr></thead><tbody>${Object.entries(RULES).map(([k,r])=>`<tr><td>${k}</td><td>${r.c}</td><td>${r.v}</td></tr>`).join("")}</tbody></table></div></details>`;
/* ---------- 퀴즈 ---------- */
let Q;
function quizHome(msg){V.innerHTML=`<div class="card"><h2>퀴즈 시작</h2><p class="hint">10문제를 무작위로 냅니다. 시나리오 100개는 규칙 R1~R5를 20개씩 섞어 생성했고, 생성 검증 결과 ${GEN_OK}/100개가 결정표와 일치합니다.</p>
<div class="row"><button class="btn" id="s1">생성 시나리오로 풀기</button><button class="ghost" id="s2">waf.log로 풀기 (${WAF.length}건)</button></div>${msg?`<p class="no">${msg}</p>`:""}</div>${dtTbl().replace("<details>",'<details class="card">')}`}
function begin(pool){if(!pool.length)return quizHome("불러온 waf.log 시나리오가 없습니다. 'waf.log 불러오기' 탭에서 먼저 불러오세요.");Q={l:shuf(pool).slice(0,10),i:0,s:0};ask()}
function ask(){const sc=Q.l[Q.i];Q.pick=null;
V.innerHTML=`<div class="meta"><span>문제 ${Q.i+1} / ${Q.l.length} · ${sc.src}${sc.src=="생성"?" #"+sc.id:""}</span><span>정답 ${Q.s}</span></div><div class="card">${polTxt(sc.pol)}${tbl(sc.rows)}
<h3>판정</h3><div class="row"><button class="ch" data-p="정탐">정탐</button><button class="ch" data-p="오탐">오탐</button></div>
<h3>근거 문장</h3><p class="hint">임계치, 초과 여부, 출발지 수, 응답 코드를 근거로 쓰세요.</p><textarea id="why" rows="3" placeholder="예) 합산 pps가 임계치를 초과했고 ..."></textarea>
<div class="row" style="margin-top:12px"><button class="btn" id="go" disabled>제출하고 채점</button></div><div id="fb"></div></div>`}
function chk(){const g=$("#go");if(g)g.disabled=!(Q.pick&&$("#why").value.trim())||Q.done}
function submit(){const sc=Q.l[Q.i],j=judge(sc,Q.pick,$("#why").value);Q.done=true;if(j.ok)Q.s++;
$$(".ch").forEach(b=>{b.classList.remove("sel");if(b.dataset.p==j.d.verdict)b.classList.add("right");else if(b.dataset.p==Q.pick)b.classList.add("wrong")});
$("#why").disabled=true;$("#go").disabled=true;const f=j.d.f;
$("#fb").innerHTML=`<div class="fb"><b class="${j.ok?"ok":"no"}">${j.ok?"정답":"오답"}</b> · 판정 ${j.vOk?'<span class="ok">일치</span>':'<span class="no">불일치</span>'} · 근거 키워드 ${j.n}/${j.R.kw.length} (${j.R.need}개 이상 필요)
<div style="margin:8px 0">${j.hits.map(h=>`<span class="kw ${h[1]?"y":""}">${h[1]?"✓":"–"} ${h[0]}</span>`).join("")}</div>
<div>결정표 ${j.d.id}: ${j.R.c} → <b>${j.d.verdict}</b></div><p class="hint" style="margin:6px 0 0">${j.R.ex}</p>
<p class="hint" style="margin:6px 0 0">계산값: 합산 pps ${f.sum.toLocaleString()} / 임계치 ${sc.pol.thr.toLocaleString()}, 출발지 ${f.srcs}개 / 기준 ${sc.pol.multi}개, 오류 응답 ${f.err?"다수":"소수"}</p></div>
<div class="row" style="margin-top:12px"><button class="btn" id="nx">${Q.i+1<Q.l.length?"다음 문제":"결과 보기"}</button></div>`;$("#nx").focus()}
function qEnd(){V.innerHTML=`<div class="card"><h2>결과</h2><p style="font-size:2.2rem;font-weight:700;margin:0">${Q.s} / ${Q.l.length}</p><p class="hint">판정과 근거 키워드를 모두 충족해야 정답입니다.</p><button class="btn" id="re">다시 풀기</button></div>`}
/* ---------- 표본 검수 ---------- */
function review(){const S=shuf(GEN).slice(0,10);window.RV=S;
V.innerHTML=`<div class="card"><h2>생성 시나리오 표본 검수</h2><p class="hint">에이전트가 만든 100개 중 무작위 10개입니다. 로그와 정책을 읽고 결정표 판정이 타당한지 검수하세요. (생성 검증 ${GEN_OK}/100 일치)</p><div class="row"><button class="ghost" id="rn">표본 다시 뽑기</button></div></div>
${S.map((sc,i)=>{const d=decide(sc);return`<div class="card" data-i="${i}"><div class="meta"><span>표본 ${i+1} · 시나리오 #${sc.id}</span><span>결정표 ${d.id} → <b>${d.verdict}</b></span></div>${polTxt(sc.pol)}${tbl(sc.rows)}
<div class="row" style="margin-top:10px"><button class="ch" data-r="타당">타당</button><button class="ch" data-r="수정 필요">수정 필요</button></div><input type="text" class="rn" placeholder="수정 필요한 이유 (선택)" style="margin-top:8px"></div>`}).join("")}
<div class="card"><button class="btn" id="rd">검수 결과 정리</button><textarea id="ro" class="m" rows="8" style="margin-top:12px" readonly placeholder="정리 버튼을 누르면 검수 보고가 여기에 나옵니다."></textarea></div>`}
function reviewDone(){const L=[];let ok=0,ng=0,no=0;
$$("[data-i]").forEach(c=>{const sc=window.RV[+c.dataset.i],s=c.querySelector(".ch.sel"),r=s?s.dataset.r:"미검수",d=decide(sc);
if(r=="타당")ok++;else if(r=="미검수")no++;else ng++;
L.push(`#${sc.id} ${d.id}/${d.verdict} → ${r}${r=="수정 필요"&&c.querySelector(".rn").value?" : "+c.querySelector(".rn").value:""}`)});
$("#ro").value=`표본 검수 결과 (타당 ${ok} / 수정 필요 ${ng} / 미검수 ${no})\n`+L.join("\n")}
/* ---------- waf.log ---------- */
const SAMPLE=`time="2026-11-20 10:01:03" type="HTTP Flood" src=45.12.8.9 dst=172.16.1.20:80 rule="HTTP GET Flood 임계치 탐지" pps=2100 code=503 action=Block
time="2026-11-20 10:01:04" type="HTTP Flood" src=103.7.44.2 dst=172.16.1.20:80 rule="HTTP GET Flood 임계치 탐지" pps=1900 code=503 action=Block
time="2026-11-20 10:01:04" type="HTTP Flood" src=121.9.3.77 dst=172.16.1.20:80 rule="HTTP GET Flood 임계치 탐지" pps=2300 code=200 action=Alert
time="2026-11-20 10:01:05" type="HTTP Flood" src=175.4.2.9 dst=172.16.1.20:80 rule="HTTP GET Flood 임계치 탐지" pps=2000 code=502 action=Block
time="2026-11-20 10:01:05" type="HTTP Flood" src=211.8.1.5 dst=172.16.1.20:80 rule="HTTP GET Flood 임계치 탐지" pps=2200 code=503 action=Block
time="2026-11-20 11:20:10" type="Brute Force" src=45.30.9.8 dst=172.16.1.30:443 rule="로그인 반복 시도 임계치 탐지" pps=3200 code=401 action=Alert
time="2026-11-20 11:20:11" type="Brute Force" src=45.30.9.8 dst=172.16.1.30:443 rule="로그인 반복 시도 임계치 탐지" pps=3400 code=401 action=Alert
time="2026-11-20 11:20:12" type="Brute Force" src=45.30.9.8 dst=172.16.1.30:443 rule="로그인 반복 시도 임계치 탐지" pps=3100 code=403 action=Block`;
function norm(o){const g=(...k)=>{for(const x of k)if(o[x]!=null&&o[x]!=="")return String(o[x]);return""};
return{t:g("time","ts","timestamp","탐지시간"),type:g("type","attack","attack_type","공격유형"),src:g("src","src_ip","client","출발지"),dst:g("dst","dst_ip","dest","목적지"),name:g("rule","name","msg","탐지명"),pps:+g("pps")||0,code:+g("code","status","resp","응답코드")||0,act:g("action","act")}}
function parseLine(l){l=l.trim();if(!l||l[0]=="#")return null;
try{if(l[0]=="{")return norm(JSON.parse(l));
if(l.includes("=")){const o={};for(const m of l.matchAll(/([\w가-힣]+)=("[^"]*"|\S+)/g))o[m[1]]=m[2].replace(/^"|"$/g,"");return norm(o)}
const c=l.split(/\t|\||,/).map(x=>x.trim());if(c.length<8)return null;
return norm({time:c[0],type:c[1],src:c[2],dst:c[3],rule:c[4],pps:c[5],code:c[6],action:c[7]})}catch(e){return null}}
function wafLoad(){const txt=$("#wl").value,rows=txt.split(/\r?\n/).map(parseLine).filter(r=>r&&r.src);
const pol={thr:+$("#pt").value||5000,multi:+$("#pm").value||5,win:10,exempt:$("#pe").value.split(",").map(x=>x.trim()).filter(Boolean)};
const G={};rows.forEach(r=>(G[r.type+"|"+r.dst]=G[r.type+"|"+r.dst]||[]).push(r));
WAF=Object.values(G).map((rs,i)=>({id:i+1,pol,rows:rs.sort((a,b)=>a.t<b.t?-1:1).slice(0,12),src:"waf.log"}));
$("#wst").textContent=`읽은 줄 ${txt.split(/\r?\n/).filter(x=>x.trim()).length}개 중 ${rows.length}개를 해석했고, 시나리오 ${WAF.length}개를 만들었습니다. '퀴즈' 탭에서 풀 수 있습니다.`}
function wafTab(){V.innerHTML=`<div class="card"><h2>waf.log를 시나리오로 읽기</h2><p class="hint">파일을 고르거나 내용을 붙여 넣으세요. key=value, JSON 한 줄, 탭·쉼표·| 구분(탐지 시간, 공격 유형, 출발지, 목적지, 탐지명, pps, 응답 코드, action 순서) 형식을 읽습니다. 공격 유형과 목적지가 같은 줄끼리 시나리오 1개로 묶습니다.</p>
<input type="file" id="wf" accept=".log,.txt,.csv,.json" style="margin-bottom:10px"><textarea id="wl" class="m" rows="9" placeholder="waf.log 내용"></textarea>
<div class="g" style="margin-top:10px"><div><label>임계치(pps)</label><input type="number" id="pt" value="5000"></div><div><label>다수 출발지 기준(개)</label><input type="number" id="pm" value="5"></div><div><label>예외 대역(쉼표 구분)</label><input type="text" id="pe" value="10.10.0., 192.168.50."></div></div>
<div class="row" style="margin-top:12px"><button class="btn" id="wb">시나리오로 만들기</button><button class="ghost" id="ws">예시 로그 채우기</button><button class="ghost" id="wr">data/waf.log 불러오기</button></div><p class="hint" id="wst" style="margin-top:10px">${WAF.length?"현재 "+WAF.length+"개 시나리오가 있습니다.":""}</p></div>`}
function wafRepo(){fetch("data/waf.log").then(r=>{if(!r.ok)throw 0;return r.text()}).then(t=>{$("#wl").value=t;wafLoad()}).catch(()=>{$("#wst").textContent="data/waf.log를 불러오지 못했습니다. GitHub Pages 주소나 로컬 서버(python -m http.server)에서 열었는지, 파일 위치가 맞는지 확인하세요."})}
/* ---------- 이벤트 ---------- */
function tab(t){$$(".tab").forEach(b=>b.classList.toggle("on",b.dataset.t==t));({quiz:()=>quizHome(),rev:review,waf:wafTab})[t]()}
document.addEventListener("click",e=>{const b=e.target.closest("button");if(!b)return;
if(b.dataset.t)return tab(b.dataset.t);
if(b.id=="s1")return begin(GEN);if(b.id=="s2")return begin(WAF);if(b.id=="re")return quizHome();
if(b.id=="go")return submit();
if(b.id=="nx"){Q.i++;Q.done=false;return Q.i<Q.l.length?ask():qEnd()}
if(b.id=="rn")return review();if(b.id=="rd")return reviewDone();
if(b.id=="wr")return wafRepo();if(b.id=="wb")return wafLoad();if(b.id=="ws"){$("#wl").value=SAMPLE;return}
if(b.dataset.p&&!Q.done){$$(".ch").forEach(x=>x.classList.remove("sel"));b.classList.add("sel");Q.pick=b.dataset.p;chk()}
if(b.dataset.r){b.parentNode.querySelectorAll(".ch").forEach(x=>x.classList.remove("sel"));b.classList.add("sel")}});
document.addEventListener("input",e=>{if(e.target.id=="why")chk()});
document.addEventListener("change",e=>{if(e.target.id=="wf"){const f=e.target.files[0];if(f){const r=new FileReader();r.onload=()=>{$("#wl").value=r.result};r.readAsText(f)}}});
quizHome();
