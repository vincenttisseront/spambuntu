// Aperçu d'une bannière pendant la saisie : le contenu du formulaire est envoyé dans le cadre isolé, le serveur fait le rendu.
document.addEventListener('DOMContentLoaded', () => {
  const source = document.getElementById('banner-form'), options = document.getElementById('preview-form');
  if (!source || !options) return;
  let timer = 0;
  const show = () => {
    const form = document.createElement('form');
    form.method = 'post'; form.action = options.action; form.target = 'apercu'; form.hidden = true;
    const add = (name, value) => { const input = document.createElement('input'); input.type = 'hidden'; input.name = name; input.value = value; form.append(input); };
    for (const [name, value] of new FormData(source)) add(name, value);
    for (const field of options.querySelectorAll('select')) add(field.name, field.value);
    document.body.append(form);
    form.submit();
    form.remove();
  };
  const later = () => { clearTimeout(timer); timer = setTimeout(show, 350); };
  source.addEventListener('input', later);
  options.addEventListener('change', show);
  options.querySelector('button').hidden = true;
  options.addEventListener('submit', (event) => { event.preventDefault(); show(); });
  document.querySelectorAll('[data-presets]').forEach((row) => {
    row.hidden = false;
    row.addEventListener('click', (event) => {
      const button = event.target.closest('[data-colors]');
      if (!button) return;
      const values = button.dataset.colors.split(',');
      ['fill', 'border', 'ink'].forEach((name, i) => { source.elements[name].value = values[i]; });
      show();
    });
  });
  if (!document.querySelector('iframe[name=apercu][src]')) show();
});
