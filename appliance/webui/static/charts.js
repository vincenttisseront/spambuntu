// Infobulle des graphiques : souris, toucher et clavier (flèches). Les valeurs figurent aussi dans le tableau sous le graphique.
document.addEventListener('DOMContentLoaded', () => {
  const plots = document.querySelectorAll('svg[data-viz]');
  if (!plots.length) return;
  const tip = document.createElement('div');
  tip.className = 'viz-tip'; tip.hidden = true; tip.setAttribute('role', 'status');
  document.body.append(tip);
  const line = (cls, value, label) => {
    const row = document.createElement('div'), key = document.createElement('span'), strong = document.createElement('strong'), name = document.createElement('span');
    key.className = 'tip-key ' + cls; strong.textContent = value; name.textContent = label;
    row.append(key, strong, name); return row;
  };
  plots.forEach((svg) => {
    const cols = [...svg.querySelectorAll('.viz-col')];
    let active = -1;
    const hide = () => { tip.hidden = true; cols.forEach((c) => c.classList.remove('on')); active = -1; };
    const show = (index) => {
      if (index < 0 || index >= cols.length) return;
      if (index !== active) {
        cols.forEach((c, i) => c.classList.toggle('on', i === index));
        const col = cols[index], head = document.createElement('div');
        head.className = 'tip-head'; head.textContent = col.dataset.when;
        tip.replaceChildren(head, ...col.dataset.rows.split(';').map((r) => line(...r.split('|'))));
        active = index;
      }
      tip.hidden = false;
      const box = cols[index].querySelector('.viz-hit').getBoundingClientRect(), w = tip.offsetWidth;
      tip.style.left = Math.max(8, Math.min(window.innerWidth - w - 8, box.left + box.width / 2 - w / 2)) + 'px';
      tip.style.top = Math.max(8, box.top - tip.offsetHeight - 6) + 'px';
    };
    cols.forEach((c, i) => { c.addEventListener('pointerenter', () => show(i)); c.addEventListener('pointerdown', () => show(i)); });
    svg.addEventListener('pointerleave', hide);
    svg.addEventListener('blur', hide);
    svg.addEventListener('keydown', (e) => {
      const step = { ArrowLeft: -1, ArrowRight: 1 }[e.key];
      if (e.key === 'Escape') hide();
      if (!step) return;
      e.preventDefault();
      show(active < 0 ? (step > 0 ? 0 : cols.length - 1) : Math.max(0, Math.min(cols.length - 1, active + step)));
    });
  });
});
// data-refresh="secondes" : recharge la page tant qu'un travail est en cours.
document.addEventListener('DOMContentLoaded', () => {
  const busy = document.querySelector('[data-refresh]');
  if (busy) setTimeout(() => window.location.reload(), Math.max(2, Number(busy.dataset.refresh)) * 1000);
});
