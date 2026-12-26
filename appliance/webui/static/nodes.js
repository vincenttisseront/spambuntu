/* Nœuds : attente d'une nouvelle machine, et état demandé au nœud sans retarder la page.
   Le texte reçu passe par textContent. Le seul fragment HTML inséré est rendu par cette console, qui échappe ce que dit le nœud. */
(() => {
  "use strict";

  const wait = document.getElementById("nd-wait");
  if (wait) {
    const text = document.getElementById("nd-wait-text"), open = document.getElementById("nd-open");
    const EVERY = 4000, UNTIL = Date.now() + 17 * 60_000;       // le code vaut 15 minutes
    const show = (state, message) => {
      wait.dataset.state = state;
      if (text.textContent !== message) text.textContent = message;
    };
    const ask = async () => {
      if (document.hidden) return setTimeout(ask, EVERY);         // onglet en arrière-plan : on ne sollicite pas la passerelle
      try {
        const res = await fetch(wait.dataset.url, { credentials: "same-origin" });
        if (res.status === 401) { location.href = "/login"; return; }
        const data = await res.json();
        if (data.state === "arrived") {
          show("arrived", data.text);
          open.href = data.url;
          open.hidden = false;
          open.focus();
          return;
        }
        if (data.state === "refused" || data.state === "expired") { show("ended", data.text); return; }
        if (data.state === "unknown") show("waiting", data.text);
      } catch (_) { show("waiting", "La passerelle ne répond pas. Nouvel essai dans quelques secondes."); }
      if (Date.now() < UNTIL) setTimeout(ask, EVERY);
    };
    setTimeout(ask, EVERY);
  }

  document.querySelectorAll("[data-live]").forEach(async (box) => {
    try {
      const res = await fetch(box.dataset.live, { credentials: "same-origin" });
      if (res.redirected || !res.ok) throw new Error(String(res.status));      // session expirée : la page de connexion n'a rien à faire ici
      const parts = new DOMParser().parseFromString(await res.text(), "text/html").body.children;
      box.replaceChildren(...parts);
    } catch (_) {
      const message = box.querySelector("p");
      if (message) message.textContent = "Le nœud n'a pas pu être interrogé. Rechargez la page pour réessayer.";
    }
  });
})();
