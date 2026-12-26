// Formulaires de réglages : focus sur l'erreur, bouton occupé pendant l'envoi, avertissement avant de perdre une saisie.
document.addEventListener('DOMContentLoaded', () => {
  const menu = document.querySelector('[data-nav-toggle]');
  if (menu) menu.addEventListener('click', () => {
    const open = document.body.classList.toggle('nav-open');
    menu.setAttribute('aria-expanded', String(open));
  });
  const first = document.querySelector('[data-autofocus]');
  if (first) first.focus();
  document.querySelectorAll('form').forEach((form) => {
    form.addEventListener('submit', (event) => {
      if (event.defaultPrevented) return;                   // saisie refusée avant l'envoi : le bouton reste utilisable
      const button = form.querySelector('button.primary[type=submit]');
      if (button && !('keepEnabled' in form.dataset)) { button.setAttribute('aria-busy', 'true'); setTimeout(() => { button.disabled = true; }, 0); }
    });
  });
  // data-show-if="champ=valeur|valeur" : n'affiche le bloc que si le champ (liste ou case) a cette valeur.
  const update = () => document.querySelectorAll('[data-show-if]').forEach((block) => {
    const [name, wanted] = block.dataset.showIf.split('=');
    const field = document.querySelector(`[name="${name}"]`);
    if (!field) return;
    const value = field.type === 'checkbox' ? (field.checked ? 'on' : 'off') : field.value;
    block.hidden = !wanted.split('|').includes(value);
  });
  document.addEventListener('change', update);
  const tab = document.querySelector('.tabs a.active');             // onglet courant visible sur un petit écran
  if (tab) tab.parentElement.scrollLeft = tab.offsetLeft - (tab.parentElement.clientWidth - tab.offsetWidth) / 2;
  update();
});
