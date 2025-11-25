

(() => {
  "use strict";

  const $ = (sel, el = document) => el.querySelector(sel);
  const $$ = (sel, el = document) => [...el.querySelectorAll(sel)];
  const byId = (id) => document.getElementById(id);

  const state = { lastResult: null };

  const apiBase = (() => {
    if (typeof window.LINKSEGURO_API === "string" && window.LINKSEGURO_API.trim() !== "") {
      return window.LINKSEGURO_API.replace(/\/+$/, "");
    }
    return "";
  })();

  // ===== VIEWS =====
  function showView(view) {
    const mainView = document.querySelector("main");
    const secProteger = byId("proteger");
    const secQuem = byId("quem-somos");
    const v = view || "verificar";
    if (mainView) mainView.hidden = (v !== "verificar");
    if (secProteger) secProteger.hidden = (v !== "proteger");
    if (secQuem) secQuem.hidden = (v !== "quem-somos");
  }

  function initDefaultView() {
    const hash = (window.location.hash || "").replace("#", "");
    const allowed = ["verificar", "proteger", "quem-somos"];
    if (allowed.includes(hash)) {
      showView(hash);
    } else {
      showView("verificar");
    }
  }

  function enableSmoothAnchors() {
    const viewIds = new Set(["verificar", "proteger", "quem-somos"]);
    $$('a[href^="#"]').forEach(a => {
      a.addEventListener("click", (ev) => {
        const href = a.getAttribute("href") || "";
        if (!href.startsWith("#")) return;
        const id = href.slice(1);
        if (viewIds.has(id)) {
          ev.preventDefault();
          showView(id);
          const target = id === "verificar" ? ($('a[id="verificar"]') || document.querySelector("main")) : byId(id);
          if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
          const nav = byId("mainNav");
          if (nav && nav.classList.contains("show") && window.bootstrap?.Collapse) {
            new bootstrap.Collapse(nav).hide();
          }
          try { window.history.replaceState(null, "", "#" + id); } catch {}
          return;
        }
        ev.preventDefault();
        const target = byId(id);
        if (target) target.scrollIntoView({ behavior: "smooth", block: "start" });
        const nav = byId("mainNav");
        if (nav && nav.classList.contains("show") && window.bootstrap?.Collapse) {
          new bootstrap.Collapse(nav).hide();
        }
      });
    });
  }

  function enableAccordion() {
    const toggle = byId("acc-toggle");
    const panel = byId("acc-panel");
    if (!toggle || !panel) return;
    toggle.addEventListener("click", () => {
      const isOpen = !panel.hidden;
      panel.hidden = isOpen;
      toggle.setAttribute("aria-expanded", String(!isOpen));
      panel.classList.toggle("show", !isOpen);
    });
    panel.hidden = true;
    toggle.setAttribute("aria-expanded", "false");
  }

  // ===== HELPERS =====
  function escapeHtml(s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }

  function showError(err, box, verdictEl) {
    const msg = (err && err.message) ? err.message : "Erro inesperado";
    const stackOrMsg = String(err && err.stack || msg);
    const verdictBox = verdictEl || byId("veredito");
    const checklistBox = byId("checklist") || box;
    if (verdictBox) verdictBox.textContent = "Erro";
    if (box) {
      box.hidden = false;
      box.removeAttribute("hidden");
    }
    if (checklistBox) {
      checklistBox.innerHTML = `
        <div class="alert alert-danger mb-2">
          <strong>Falha:</strong> ${escapeHtml(msg)}
        </div>
        <pre class="bg-light border rounded p-2 small text-wrap">${escapeHtml(stackOrMsg)}</pre>
      `;
    }
  }

  function renderResult(data, box, verdictEl) {
    try {
      state.lastResult = data;
      const verdict = data.verdict || data.veredito || data.status || (data.perigoso ? "Perigoso" : (data.seguranca || "Indefinido"));
      const verdictBox = verdictEl || byId("veredito");
      if (verdictBox) {
        const verdictMap = {
          'provavelmente_ok': 'Provavelmente seguro',
          'suspeito': 'Suspeito',
          'atenção': 'Atenção',
          'atencao': 'Atenção',
          'perigoso': 'Perigoso'
        };
        const verdictText = verdictMap[verdict.toLowerCase()] || verdict;
        verdictBox.textContent = verdictText || "Indefinido";
        verdictBox.className = 'card p-3 mb-3';
        if (verdict.toLowerCase() === 'provavelmente_ok') {
          verdictBox.classList.add('veredito-safe');
        } else if (verdict.toLowerCase() === 'suspeito' || verdict.toLowerCase() === 'atenção' || verdict.toLowerCase() === 'atencao') {
          verdictBox.classList.add('veredito-warning');
        } else if (verdict.toLowerCase() === 'perigoso') {
          verdictBox.classList.add('veredito-danger');
        }
      }

      const urlAnal = data.url_analisada || data.url || "";
      const dominioIdade = data.dominio_idade_dias;
      const tls = data.tls || {};
      const hsts = data.hsts || {};
      const sec = data.security_headers || {};
      const mixed = data.mixed_content || {};
      const httpStatus = data.http_status || {};
      const urlClean = data.url_clean || {};

      const resumoSimples = [];
      const detalhesNerd = [];

      function addSimple(label, value, fonte) {
        if (value === null || value === undefined) return;
        const txt = String(value).trim();
        if (!txt) return;
        resumoSimples.push({ label: String(label), value: txt, fonte: String(fonte || "") });
      }

      function addNerd(label, value, fonte) {
        if (value === null || value === undefined) return;
        const txt = String(value).trim();
        if (!txt) return;
        detalhesNerd.push({ label: String(label), value: txt, fonte: String(fonte || "") });
      }

      if (urlClean.scheme && urlClean.host) {
        addSimple("Site analisado", `${urlClean.host}`, "URL informada");
      }

      try {
        const secApis = data.security_apis || {};
        const priority = secApis.priority || {};
        if (priority && Object.keys(priority).length > 0 && priority.source && priority.source !== "N/A") {
          const emoji = priority.safe === true ? "✅" : priority.safe === false ? "⚠️" : "ℹ️";
          const status = priority.status || "Status desconhecido";
          const source = priority.source || "Fonte desconhecida";
          addSimple(`${emoji} Verificação de ameaças`, status, source);
        }
      } catch (e) {
        console.warn("Erro ao processar security_apis:", e);
      }

      if (tls && tls.valid !== undefined) {
        if (tls.valid === true) {
          addSimple("🔒 Conexão segura", "Sim, certificado válido", "Verificação TLS");
        } else {
          addSimple("⚠️ Conexão segura", "Problema detectado no certificado", "Verificação TLS");
        }
      }

      if (typeof dominioIdade === "number") {
        if (dominioIdade < 30) {
          addSimple("📅 Idade do site", `Muito recente (${dominioIdade} dias) - atenção!`, "Consulta WHOIS");
        } else if (dominioIdade < 365) {
          addSimple("📅 Idade do site", `Relativamente novo (${dominioIdade} dias)`, "Consulta WHOIS");
        } else {
          addSimple("📅 Idade do site", `Estabelecido (${dominioIdade} dias)`, "Consulta WHOIS");
        }
      } else {
        addSimple("📅 Idade do site", "Não foi possível determinar", "Consulta WHOIS");
      }

      if (hsts && typeof hsts.present === "boolean") {
        addSimple("🛡️ Proteção HSTS", hsts.present ? "Sim" : "Não configurado", "Cabeçalhos HTTP");
      }

      if (mixed && mixed.https !== undefined) {
        const mc = mixed.mixed_content_suspected === true;
        if (mixed.https && mc) {
          addSimple("⚠️ Conteúdo misto", "Detectado - pode comprometer a segurança", "Análise da página");
        } else if (mixed.https) {
          addSimple("✅ Conteúdo misto", "Não detectado", "Análise da página");
        }
      }

      try {
        const secApis = data.security_apis || {};
        const allChecks = secApis.all_checks || {};
        if (allChecks.google_safe_browsing) {
          const gsb = allChecks.google_safe_browsing;
          if (gsb.checked) {
            const status = gsb.safe ? "Nenhuma ameaça" : `${gsb.threats?.length || 0} ameaça(s) detectada(s)`;
            addNerd("Google Safe Browsing", status, "API de Segurança");
          } else {
            addNerd("Google Safe Browsing", `Erro: ${gsb.error || "N/A"}`, "API de Segurança");
          }
        }
        if (allChecks.virustotal) {
          const vt = allChecks.virustotal;
          if (vt.checked) {
            const status = `${vt.malicious || 0} malicioso(s) / ${vt.total_engines || 0} engines`;
            addNerd("VirusTotal", status, "API de Segurança");
          } else {
            addNerd("VirusTotal", `Erro: ${vt.error || "N/A"}`, "API de Segurança");
          }
        }
        if (allChecks.otx) {
          const otx = allChecks.otx;
          if (otx.checked) {
            const status = otx.safe ? "Nenhum indicador" : `${otx.pulse_count || 0} pulse(s) de ameaça`;
            addNerd("AlienVault OTX", status, "API de Segurança");
          } else {
            addNerd("AlienVault OTX", `Erro: ${otx.error || "N/A"}`, "API de Segurança");
          }
        }
        if (allChecks.urlscan) {
          const us = allChecks.urlscan;
          if (us.checked) {
            const status = us.safe ? "Limpo" : `Malicioso (Score: ${us.score || 0})`;
            addNerd("URLScan.io", status, "API de Segurança");
          } else {
            addNerd("URLScan.io", `Erro: ${us.error || "N/A"}`, "API de Segurança");
          }
        }
      } catch (e) {
        console.warn("Erro ao processar detalhes das APIs:", e);
      }

      if (urlAnal) addNerd("URL completa", urlAnal, "Entrada do usuário");
      if (urlClean.scheme || urlClean.host) {
        addNerd("Esquema / Host", `${urlClean.scheme || "?"}://${urlClean.host || "?"}`, "Normalização da URL");
      }
      if (typeof dominioIdade === "number") {
        addNerd("Idade do domínio", `${dominioIdade} dias`, "Consulta RDAP/WHOIS");
      }
      if (httpStatus.status_code) {
        addNerd("Status HTTP", `${httpStatus.status_code} (${httpStatus.http_version || "HTTP"})`, "Requisição HTTP");
      }
      if (tls && (tls.valid !== undefined || tls.error || tls.protocol)) {
        const partes = [];
        if (tls.valid === true) partes.push("Certificado válido");
        if (tls.valid === false) partes.push("Problema com certificado");
        if (tls.protocol) partes.push(`Protocolo: ${tls.protocol}`);
        if (tls.cipher && tls.cipher.length) partes.push(`Cipher: ${String(tls.cipher[0])}`);
        addNerd("TLS/HTTPS", partes.join(" — ") || "Sem detalhes", "Handshake TLS");
      }
      if (hsts && typeof hsts.present === "boolean") {
        const partes = [];
        partes.push(hsts.present ? "HSTS presente" : "HSTS ausente");
        if (typeof hsts.max_age === "number") partes.push(`max-age=${hsts.max_age}`);
        if (hsts.include_subdomains) partes.push("inclui subdomínios");
        if (hsts.preload) partes.push("preload");
        addNerd("HSTS", partes.join(" — "), "Header Strict-Transport-Security");
      }
      if (sec) {
        const missing = (sec.missing || []).join(", ") || "Nenhum ausente";
        const presentKeys = Object.keys(sec.present || {});
        const present = presentKeys.length ? `Presentes: ${presentKeys.join(", ")}` : "Nenhum detectado";
        addNerd("Cabeçalhos de segurança", `${present}. Ausentes: ${missing}`, "Headers HTTP de segurança");
      }
      if (mixed && mixed.https !== undefined) {
        const mc = mixed.mixed_content_suspected === true;
        const txt = mixed.https ? (mc ? "Detectado (http:// em página https://)" : "Não detectado") : "Não aplicável (site não usa HTTPS)";
        addNerd("Conteúdo misto", txt, "Análise de recursos da página");
      }

      const tabelaSimples = resumoSimples.length ? `<div class="table-responsive"><table class="table table-borderless align-middle mb-0"><tbody>${resumoSimples.map(row => `<tr><th scope="row" class="ps-0" style="width: 35%;">${escapeHtml(row.label)}</th><td class="pe-0" style="width: 45%;">${escapeHtml(row.value)}</td><td class="text-muted small text-end pe-0" style="width: 20%;">${escapeHtml(row.fonte)}</td></tr>`).join("")}</tbody></table></div>` : "<p class='text-muted'>Nenhuma informação disponível.</p>";

      const tabelaNerd = detalhesNerd.length ? `<div class="table-responsive"><table class="table table-sm align-middle mb-3"><thead><tr><th scope="col">Item</th><th scope="col">Resultado</th><th scope="col" class="text-nowrap">Fonte</th></tr></thead><tbody>${detalhesNerd.map(row => `<tr><th scope="row">${escapeHtml(row.label)}</th><td>${escapeHtml(row.value)}</td><td class="text-muted small">${escapeHtml(row.fonte)}</td></tr>`).join("")}</tbody></table></div>` : "";

      const jsonCompleto = `<details class="mb-0 mt-3"><summary class="small text-muted" style="cursor: pointer;">Ver JSON completo</summary><pre class="bg-light border rounded p-2 small text-wrap mt-2">${escapeHtml(JSON.stringify(data, null, 2))}</pre></details>`;

      const resumoBox = byId("resumo-simples");
      const checklistBox = byId("checklist");
      if (box) {
        box.hidden = false;
        box.removeAttribute("hidden");
      }
      if (resumoBox) resumoBox.innerHTML = tabelaSimples;
      if (checklistBox) checklistBox.innerHTML = tabelaNerd + jsonCompleto;
    } catch (e) {
      showError(e, box, verdictEl);
    }
  }

  // ===== VALIDAÇÃO COM LOADING =====
  function enableValidate() {
    const input = byId("url");
    const button = byId("btnValidar");
    const box = byId("resultado");
    const verdictEl = byId("veredito");
    if (!button || !input || !box) return;

    function isValidUrlLike(s) {
      return /^https?:\/\//i.test(s || "");
    }

    button.addEventListener("click", async () => {
      try {
        const value = (input.value || "").trim();
        if (!isValidUrlLike(value)) {
          input.classList.add("is-invalid");
          input.focus();
          return;
        }
        input.classList.remove("is-invalid");

        // ===== LOADING STATE =====
        button.disabled = true;
        button.classList.add("loading");
        const originalText = button.textContent;
        button.innerHTML = `
          <span class="spinner-border spinner-border-sm me-2" role="status" aria-hidden="true"></span>
          Verificando...
        `;

        const endpoint = apiBase + "/validar_link";
        const res = await fetch(endpoint, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ url: value })
        });

        if (!res.ok) {
          throw new Error(`HTTP ${res.status} ao requisitar ${endpoint}`);
        }

        const data = await res.json();
        renderResult(data, box, verdictEl);

      } catch (err) {
        showError(err, box, verdictEl);
      } finally {
        // ===== RESTORE BUTTON =====
        button.disabled = false;
        button.classList.remove("loading");
        button.textContent = "Validar Link";
      }
    });
  }

  function setYear() {
    const y = byId("year");
    if (y) y.textContent = String(new Date().getFullYear());
  }

  function init() {
    initDefaultView();
    setYear();
    enableSmoothAnchors();
    enableAccordion();
    enableValidate();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init, { once: true });
  } else {
    init();
  }
})();