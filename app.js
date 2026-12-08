const $ = (id) => document.getElementById(id);
let lastReport = "";
let lastResult = null;

function safeParseUrl(raw) {
  let value = raw.trim();
  if (!value) throw new Error("Pega primero una dirección.");
  if (/[\u0000-\u001f\u007f]/.test(value)) throw new Error("La dirección contiene caracteres de control.");
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) value = "https://" + value;
  let u;
  try { u = new URL(value); } catch { throw new Error("No se reconoce como una URL válida."); }
  if (!["http:", "https:"].includes(u.protocol)) throw new Error("Solo se analizan enlaces HTTP o HTTPS.");
  if (!u.hostname) throw new Error("No se pudo identificar el dominio.");
  return u;
}
function analyze(raw) {
  const u = safeParseUrl(raw);
  const host = u.hostname.toLowerCase();
  const alerts = [], warnings = [];
  const original = raw.trim();

  if (u.protocol !== "https:") alerts.push("No utiliza HTTPS.");
  if (u.username || u.password) alerts.push("Incluye credenciales antes del nombre del dominio.");
  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) || /^\[[0-9a-f:]+\]$/i.test(host)) alerts.push("Utiliza una dirección IP en lugar de un dominio habitual.");
  if (host.startsWith("xn--") || host.split(".").some(x => x.startsWith("xn--"))) alerts.push("Contiene una etiqueta Punycode; conviene revisar posibles caracteres visualmente similares.");
  if (host.length > 45) warnings.push("El nombre del dominio es largo.");
  if (host.split(".").length >= 5) warnings.push("Contiene varios subdominios; comprueba cuál es el dominio registrable.");
  if (original.length > 220) warnings.push("La dirección completa es inusualmente larga.");
  if (u.port && !["80","443"].includes(u.port)) warnings.push("Utiliza un puerto no habitual.");
  if (/%(?:0[0-9a-f]|1[0-9a-f]|7f)/i.test(original)) warnings.push("Contiene caracteres de control codificados.");
  if (/@/.test(u.host)) alerts.push("Contiene el carácter @ en la sección de autoridad, que puede ocultar el destino real.");
  if (/(login|verify|verification|claim|gift|bonus|free|prize|password|account|premio|regalo|gratis|bono|datos-moviles)/i.test(original)) warnings.push("Incluye términos frecuentes en mensajes de premios, regalos o verificación. Esto no demuestra fraude por sí solo.");
  if (/(bit\.ly|tinyurl\.com|t\.co|is\.gd|cutt\.ly|rb\.gy|shorturl\.at)$/i.test(host)) warnings.push("Parece utilizar un servicio de acortamiento; el destino final no se ha comprobado.");
  const params = [...u.searchParams.entries()];
  if (params.length >= 4) warnings.push("Tiene numerosos parámetros; algunos pueden ser identificadores o seguimiento.");
  for (const [k] of params) {
    if (/(password|passwd|token|session|auth|login|otp|code)/i.test(k)) warnings.push(`Parámetro que parece relacionado con autenticación: ${k}.`);
  }
  if (u.href.length > 0 && u.href.includes("#")) warnings.push("Incluye un fragmento después de #; no se ha inspeccionado su comportamiento.");

  let level = "unknown", title = "No se puede determinar", summary = "El análisis estructural no puede certificar la seguridad de este sitio.", icon = "?";
  if (alerts.length >= 2 || (alerts.length >= 1 && warnings.length >= 2)) {
    level = "high"; title = "RIESGO ELEVADO"; summary = "Hay varias señales de alerta. No abras este enlace."; icon = "!";
  } else if (alerts.length || warnings.length >= 2) {
    level = "medium"; title = "REQUIERE PRECAUCIÓN"; summary = "Hay señales que requieren verificación independiente. No introduzcas datos."; icon = "⚠";
  } else if (!alerts.length && !warnings.length) {
    level = "low"; title = "SIN INDICADORES OBVIOS"; summary = "No se detectaron señales con estas reglas; esto NO significa que sea seguro."; icon = "✓";
  }
  return {host, protocol:u.protocol.replace(":",""), path:u.pathname || "/", params:params.length, alerts, warnings, level, title, summary, original};
}
function render(r) {
  lastResult = r;
  const all = [...r.alerts.map(x=>"ALERTA: "+x), ...r.warnings.map(x=>"AVISO: "+x)];
  $("verdict").className = "verdict " + r.level;
  $("verdictIcon").textContent = r.level === "low" ? "✓" : r.level === "medium" ? "⚠" : r.level === "high" ? "!" : "?";
  $("verdictTitle").textContent = r.title;
  $("verdictSummary").textContent = r.summary;
  $("facts").innerHTML = "";
  [["Dominio",r.host],["Protocolo",r.protocol],["Ruta",r.path],["Parámetros",String(r.params)]].forEach(([k,v])=>{
    const d=document.createElement("div"); d.className="fact";
    const s=document.createElement("small"); s.textContent=k;
    const b=document.createElement("strong"); b.textContent=v;
    d.append(s,b); $("facts").append(d);
  });
  $("findings").innerHTML = "";
  if (!all.length) { const li=document.createElement("li"); li.textContent="No se encontraron indicadores en las comprobaciones disponibles."; $("findings").append(li); }
  all.forEach(x=>{const li=document.createElement("li");li.textContent=x;$("findings").append(li);});
  $("explanation").textContent = "Este resultado solo examina la estructura visible de la URL. No consulta listas de amenazas, no resuelve el dominio, no sigue redirecciones y no inspecciona la página.";
  lastReport = `COMPROBADOR DE ENLACES SEGUROS | SAFE LINK CHECKER — INFORME LOCAL\nFecha: ${new Date().toLocaleString()}\nURL: ${r.original}\nDominio: ${r.host}\nProtocolo: ${r.protocol}\nRuta: ${r.path}\nParámetros: ${r.params}\nResultado: ${r.title}\n\n${all.length ? all.join("\n") : "Sin indicadores detectados por estas reglas."}\n\nLÍMITES: No se visitó el sitio. No se comprobó reputación, DNS, certificados, contenido ni redirecciones. Un resultado limpio no garantiza seguridad.`;
  $("result").classList.remove("hidden");
}
function toast(msg){const t=$("toast");t.textContent=msg;t.classList.add("show");setTimeout(()=>t.classList.remove("show"),2300);}
$("analyzeBtn").addEventListener("click",()=>{
  try{render(analyze($("urlInput").value));}catch(e){toast(e.message);}
});
$("pasteBtn").addEventListener("click",async()=>{
  try{$("urlInput").value=await navigator.clipboard.readText();toast("Enlace pegado.");}
  catch{toast("No se pudo acceder al portapapeles. Mantén pulsado el campo y selecciona Pegar.");}
});
$("clearBtn").addEventListener("click",()=>{$("urlInput").value="";$("result").classList.add("hidden");lastResult=null;lastReport="";});
$("copyReportBtn").addEventListener("click",async()=>{if(!lastReport)return;try{await navigator.clipboard.writeText(lastReport);toast("Informe copiado.");}catch{toast("No se pudo copiar el informe.");}});
$("shareBtn").addEventListener("click",async()=>{if(!lastReport)return;if(navigator.share){try{await navigator.share({title:"Informe Comprobador de Enlaces Seguros | Safe Link Checker",text:lastReport});}catch{}}else{toast("Tu navegador no permite compartir directamente. Usa Copiar informe.");}});
$("saveBtn").addEventListener("click",()=>{
  if(!lastResult)return;
  const items=JSON.parse(localStorage.getItem("slc_history")||"[]");
  items.unshift({date:new Date().toLocaleString(),host:lastResult.host,title:lastResult.title,level:lastResult.level});
  localStorage.setItem("slc_history",JSON.stringify(items.slice(0,30))); renderHistory();toast("Guardado en este dispositivo.");
});
function renderHistory(){
  const items=JSON.parse(localStorage.getItem("slc_history")||"[]");const box=$("historyList");box.innerHTML="";
  if(!items.length){const p=document.createElement("p");p.className="empty";p.textContent="Todavía no hay análisis guardados.";box.append(p);return;}
  items.forEach(x=>{const d=document.createElement("div");d.className="history-item";const left=document.createElement("div");const b=document.createElement("strong");b.textContent=x.host;const sm=document.createElement("small");sm.textContent=x.date;left.append(b,sm);const right=document.createElement("small");right.textContent=x.title;d.append(left,right);box.append(d);});
}
$("clearHistoryBtn").addEventListener("click",()=>{if(confirm("¿Borrar el historial guardado en este dispositivo?")){localStorage.removeItem("slc_history");renderHistory();}});
renderHistory();
if("serviceWorker" in navigator && location.protocol.startsWith("http")) navigator.serviceWorker.register("./sw.js").catch(()=>{});
