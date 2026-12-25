/* Source des mises à jour : affiche les réglages du choix coché, propose les branches du dépôt. */
(() => {
  "use strict";
  const radios = [...document.querySelectorAll('input[name="source"]')];
  const blocks = document.querySelectorAll("[data-show-source]");
  const list = document.getElementById("branches");
  let asked = false;

  async function branches() {
    if (asked) return;
    asked = true;
    try {
      const res = await fetch("/api/update/branches", { credentials: "same-origin" });
      const data = await res.json();
      list.replaceChildren(...(data.branches || []).map((name) => Object.assign(document.createElement("option"), { value: name })));
    } catch (_) { /* la saisie libre reste possible */ }
  }

  function show() {
    const chosen = (radios.find((r) => r.checked) || {}).value;
    blocks.forEach((b) => { b.hidden = b.dataset.showSource !== chosen; });
    if (chosen === "branch") branches();
  }
  radios.forEach((r) => r.addEventListener("change", show));
  show();
})();
