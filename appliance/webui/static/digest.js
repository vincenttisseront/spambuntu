// Digest et portail : ajout d'horaires, couleur, aperçu de la saisie en cours. Sans script, la page reste entièrement utilisable.
document.addEventListener('DOMContentLoaded', () => {
  const box = document.querySelector('[data-times]');
  if (box) {
    const add = box.querySelector('[data-time-add]');
    const items = () => Array.from(box.querySelectorAll('[data-time]'));
    const refresh = () => { add.disabled = items().length >= 12; };
    const spare = items().pop();
    const model = spare.cloneNode(true);
    if (items().length > 1) spare.remove();            // la ligne vide ne sert que sans script
    add.hidden = false;
    add.addEventListener('click', () => {
      const item = model.cloneNode(true);
      add.before(item);
      item.querySelector('input').focus();
      refresh();
    });
    box.addEventListener('click', (event) => {
      const button = event.target.closest('[data-time-remove]');
      if (!button) return;
      const item = button.closest('[data-time]');
      if (items().length > 1) { item.remove(); add.focus(); } else { item.querySelector('input').value = ''; }
      refresh();
    });
    refresh();
  }

  const pick = document.querySelector('[data-color-pick]');
  const text = document.querySelector('[data-color-text]');
  if (pick && text) {
    pick.addEventListener('input', () => { text.value = pick.value.toUpperCase(); text.dispatchEvent(new Event('change', { bubbles: true })); });
    text.addEventListener('input', () => { if (/^#[0-9A-Fa-f]{6}$/.test(text.value)) pick.value = text.value; });
  }

  // L'aperçu est demandé par un formulaire temporaire qui vise le cadre : le formulaire de réglages n'est ni envoyé ni modifié.
  const tools = document.querySelector('[data-preview-tools]');
  const form = document.querySelector('[data-preview-form]');
  const frame = document.querySelector('.dg-mail-preview');
  if (!tools || !form || !frame) return;
  const show = () => {
    const temp = document.createElement('form');
    temp.method = 'post';
    temp.action = tools.dataset.previewUrl;
    temp.target = frame.name;
    temp.hidden = true;
    const put = (name, value) => {
      const field = document.createElement('input');
      field.type = 'hidden'; field.name = name; field.value = value;
      temp.append(field);
    };
    new FormData(form).forEach((value, name) => { if (typeof value === 'string') put(name, value); });
    tools.querySelectorAll('[data-preview]').forEach((field) => put(field.dataset.preview, field.value));
    document.body.append(temp);
    temp.submit();
    temp.remove();
  };
  let timer;
  tools.addEventListener('change', () => {
    frame.classList.toggle('mobile', tools.querySelector('[data-preview="largeur"]').value === 'mobile');
    show();
  });
  tools.querySelector('[data-preview-refresh]').addEventListener('click', show);
  form.addEventListener('change', () => { clearTimeout(timer); timer = setTimeout(show, 300); });
});
