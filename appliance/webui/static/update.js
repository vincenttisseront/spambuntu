/* Page « Mises à jour » : recherche, installation, suivi de progression.
   Aucun contenu distant n'est injecté en HTML : tout passe par textContent (notes de release comprises). */
(() => {
  "use strict";

  const csrf = document.querySelector('meta[name="csrf-token"]').content;
  const $ = (id) => document.getElementById(id);
  const BUSY = new Set(["queued", "running"]);
  const LABELS = { queued: "en attente", running: "en cours", success: "terminée", failed: "échec", rolled_back: "annulée" };
  const GIVE_UP_WAITING_MS = 90_000;
  const MAX_MISSES = 90;
  const STALE_MS = 10 * 60_000;   // à l'ouverture de la page, une recherche plus ancienne est refaite
  const canWrite = $("update-main").dataset.write === "oui";

  let last = null;        // dernier statut reçu
  let expecting = false;  // une opération a été demandée (ou détectée) et son issue n'est pas encore connue
  let baseline = "";      // started_at de la dernière opération connue avant la demande
  let expectSince = 0;
  let misses = 0;
  let timer = null;

  async function api(path, method = "GET", body) {
    const res = await fetch(path, {
      method,
      credentials: "same-origin",
      headers: { "X-CSRF-Token": csrf, "Content-Type": "application/json" },
      body: body ? JSON.stringify(body) : undefined,
    });
    if (res.status === 401) {
      location.href = "/login";
      throw new Error("Session expirée");
    }
    let data = {};
    try { data = await res.json(); } catch (_) { /* corps vide */ }
    if (!res.ok) throw new Error(data.error || `Erreur HTTP ${res.status}`);
    return data;
  }

  function banner(kind, text) {
    const el = $("banner");
    if (!text) { el.hidden = true; return; }
    el.className = `banner ${kind}`;
    el.textContent = text;
    el.hidden = false;
  }

  const isNewRun = (apply) =>
    !!apply && (apply.state === "queued" || (apply.started_at && apply.started_at > baseline));

  function ask(text, label, danger) {   // confirmation dans la page
    const box = $("confirm"), yes = $("confirm-yes"), no = $("confirm-no");
    $("confirm-text").textContent = text;
    yes.textContent = label;
    yes.className = danger ? "danger" : "primary";
    return new Promise((resolve) => {
      yes.onclick = () => box.close("oui");
      no.onclick = () => box.close("");
      box.returnValue = "";
      box.onclose = () => resolve(box.returnValue === "oui");
      box.showModal();
      no.focus();
    });
  }

  function node(tag, text, cls) {
    const el = document.createElement(tag);
    if (text) el.textContent = text;
    if (cls) el.className = cls;
    return el;
  }

  function commitRow(c, repo) {
    const li = node("li"), body = node("div");
    body.append(node("span", c.title || "(sans titre)"), node("p", [c.author, c.date && `le ${formatDate(c.date)}`].filter(Boolean).join(", "), "muted small"));
    const link = node("a", c.commit.slice(0, 7), "mono small");
    link.href = `https://github.com/${repo}/commit/${c.commit}`;
    link.rel = "noreferrer noopener";
    link.target = "_blank";
    link.setAttribute("aria-label", `Voir la modification ${c.commit.slice(0, 7)} sur GitHub`);
    li.append(body, link);
    return li;
  }

  function renderLatest(s) {
    const latest = s.check.latest, changes = s.check.changes, branch = latest.kind === "branch";
    const count = branch && changes ? changes.commits.length : 0;
    const failed = s.apply && s.apply.to === latest.version && ["failed", "rolled_back"].includes(s.apply.state);
    $("latest-failed").hidden = !failed;
    $("latest-failed").textContent = failed ? `Déjà tentée le ${formatDate(s.apply.finished_at)}. ${s.apply.message}` : "";
    $("latest-pre").hidden = branch || !latest.prerelease;
    $("latest-notes").hidden = branch;
    $("latest-commits").hidden = !count;
    $("latest-more").hidden = true;
    if (branch) {
      const known = changes && changes.complete;
      $("latest-title").textContent = known && count ? (count === 1 ? "1 modification à installer" : `${count} modifications à installer`) : "Modifications à installer";
      $("latest-meta").textContent = `Branche ${latest.branch}, dernière modification le ${formatDate(latest.published_at)}.`;
      $("latest-commits").replaceChildren(...(changes ? changes.commits : []).map((c) => commitRow(c, s.source.repo)));
      if (known && !count) {
        $("latest-more").hidden = false;
        $("latest-more").textContent = "La branche est revenue à une modification plus ancienne que la version installée.";
      } else if (count && !known) {
        $("latest-more").hidden = false;
        $("latest-more").textContent = `Les ${count} plus récentes. La version installée est plus ancienne, ou ne vient pas de cette branche.`;
      }
      $("apply-label") && ($("apply-label").textContent = known && count === 1 ? "Installer cette modification" : "Installer ces modifications");
    } else {
      $("latest-title").textContent = `Version ${latest.version}`;
      const size = latest.size ? `, ${latest.size < 1048576 ? `${Math.max(1, Math.round(latest.size / 1024))} Ko` : `${(latest.size / 1048576).toFixed(1)} Mo`}` : "";
      $("latest-meta").textContent = `Publiée le ${formatDate(latest.published_at)}${size}. Signature vérifiée avant l'installation.`;
      $("latest-notes").textContent = latest.notes || "Aucune note de version.";
      $("apply-label") && ($("apply-label").textContent = "Installer cette version");
    }
  }

  async function refreshNodes() {
    try {
      const { nodes } = await api("/api/update/nodes");
      $("nodes-card").hidden = !nodes.length;
      $("nodes").replaceChildren(...nodes.map((n) => {
        const li = node("li"), body = node("div");
        body.append(node("strong", n.name || "worker"), node("p", `Version ${n.version}`, "muted small"));
        if (n.message) body.append(node("p", n.message.replace(/[^.]$/, "$&."), "small"));
        li.append(body, node("span", n.state, `pill ${n.level}`));
        return li;
      }));
    } catch (_) { /* pas de sandbox, ou passerelle qui redémarre */ }
  }

  function formatDate(iso) {
    const d = iso ? new Date(iso) : null;
    return d && !Number.isNaN(d.getTime()) ? d.toLocaleString("fr-FR") : "";
  }

  function render(s) {
    last = s;
    const apply = s.apply;
    const running = !!apply && BUSY.has(apply.state);

    if (running && !expecting) { // page ouverte pendant une opération déjà en cours
      expecting = true;
      baseline = "";
      expectSince = Date.now();
    }
    const waiting = expecting && !isNewRun(apply);
    const inProgress = running || waiting;

    $("current").textContent = s.current_label;
    $("checked-at").textContent = formatDate(s.check.checked_at) || "jamais";
    const err = $("check-error");
    err.hidden = !s.check.error;
    err.textContent = s.check.error ? `Dernière recherche en erreur : ${s.check.error}` : "";

    const showLatest = !!(s.check.update_available && s.check.latest);
    $("latest-card").hidden = !showLatest;
    if (showLatest) renderLatest(s);
    const incomplete = !!apply && !!apply.incomplete;   // coupure en pleine installation
    $("up-to-date").hidden = showLatest || !s.check.checked_at || !!s.check.error || inProgress || incomplete;
    if (canWrite) {
      $("rollback-card").hidden = !s.can_rollback;
      $("previous-label").textContent = s.previous_label;
      for (const id of ["btn-check", "btn-apply", "btn-rollback"]) $(id).disabled = inProgress;
    }

    $("progress-card").hidden = !(expecting || inProgress);
    if (!$("progress-card").hidden) {
      const shown = waiting ? { state: "queued", percent: 0, message: "Demande envoyée…" } : apply;
      $("state-label").textContent = LABELS[shown.state] || shown.state;
      $("progress").value = shown.percent || 0;
      $("progress-message").textContent = shown.message || "";
      const log = $("log");
      log.textContent = (s.log || []).join("\n");
      log.scrollTop = log.scrollHeight;
    }

    if (expecting && waiting && Date.now() - expectSince > GIVE_UP_WAITING_MS) {
      expecting = false;
      banner("error", "L'opération ne s'est pas lancée. Consultez le journal du système.");
      return false;
    }
    if (expecting && isNewRun(apply) && !BUSY.has(apply.state)) { // issue connue
      expecting = false;
      if (apply.state === "success") {
        banner("success", `${apply.message}. La page va se recharger…`);
        setTimeout(() => location.reload(), 2000);
      } else {
        banner(apply.state === "rolled_back" ? "warning" : "error", apply.message);
      }
      return false;
    }
    if (!inProgress && !expecting && incomplete) {
      banner("error", apply.message);
    } else if (!inProgress && !expecting && s.running_version !== s.current) {
      banner("warning", `La console tourne encore en version ${s.running_version} alors que la version ${s.current} est installée : redémarrez le service spambuntu-webui.`);
    }
    return inProgress || expecting;
  }

  async function refresh() {
    clearTimeout(timer);
    try {
      const status = await api("/api/update/status");
      misses = 0;
      if (render(status)) timer = setTimeout(refresh, 1500);
    } catch (exc) {
      if (!expecting) { banner("error", exc.message); return; }
      misses += 1; // la console redémarre pendant la mise à jour : c'est normal, on réessaie
      $("progress-message").textContent = "La console redémarre, reconnexion en cours…";
      if (misses > MAX_MISSES) {
        expecting = false;
        banner("error", "La console ne répond plus. Vérifiez l'appliance (systemctl status spambuntu-webui).");
        return;
      }
      timer = setTimeout(refresh, 2000);
    }
  }

  function startExpecting() {
    baseline = (last && last.apply && last.apply.started_at) || "";
    expecting = true;
    expectSince = Date.now();
    banner(null);
  }

  async function search() {
    banner(null);
    $("btn-check").disabled = true;
    try {
      render(await api("/api/update/check", "POST"));
    } catch (exc) {
      banner("error", exc.message);
    } finally {
      if (last) render(last);
    }
  }

  async function run(path, body) {
    startExpecting();
    try {
      await api(path, "POST", body);
    } catch (exc) {
      expecting = false;
      banner("error", exc.message);
      render(last);
      return;
    }
    refresh();
  }

  if (canWrite) {
    $("btn-check").addEventListener("click", search);
    $("btn-apply").addEventListener("click", async () => {
      const latest = last && last.check.latest;
      if (!latest) return;
      const what = latest.kind === "branch" ? `les modifications de la branche ${latest.branch} (${latest.commit.slice(0, 7)})` : `la version ${latest.version}`;
      if (await ask(`Installer ${what} ? La console sera indisponible quelques secondes. Le courrier reçu pendant ce temps est présenté de nouveau par l'expéditeur.`, "Installer")) {
        run("/api/update/apply", { version: latest.version });
      }
    });
    $("btn-rollback").addEventListener("click", async () => {
      if (await ask(`Revenir à la version ${last.previous_label} ?`, "Revenir à cette version", true)) run("/api/update/rollback");
    });
  }

  refresh().then(() => {
    const at = last && last.check.checked_at ? new Date(last.check.checked_at).getTime() : 0;
    if (canWrite && last && !expecting && Date.now() - at > STALE_MS) search();
  });
  refreshNodes();
  setInterval(refreshNodes, 15_000);
})();
