// Réglage réseau à l'essai : compte à rebours, et rechargement quand son état change. Sans JavaScript, la page dit la même chose à chaque chargement.
(() => {
  const box = document.querySelector('[data-network-trial]');
  if (!box) return;
  const left = box.querySelector('[data-network-left]');
  const end = performance.now() + Number(box.dataset.remaining) * 1000;
  let over = false;
  const show = () => {
    const seconds = Math.max(0, Math.round((end - performance.now()) / 1000));
    left.textContent = seconds ? `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')} restantes` : 'Délai dépassé : l\'ancien réglage revient';
    over = !seconds;
  };
  show();
  setInterval(show, 1000);
  const ask = async () => {
    try {
      const answer = await fetch('/api/reseau', { credentials: 'same-origin', signal: AbortSignal.timeout(4000) });
      const data = answer.ok ? await answer.json() : null;
      if (data && (!data.trial || data.state !== box.dataset.state)) { location.replace('/reseau'); return; }
    } catch (_) { /* adresse changée ou coupure passagère : le compte à rebours continue */ }
    setTimeout(ask, over ? 5000 : 3000);
  };
  setTimeout(ask, 3000);
})();
