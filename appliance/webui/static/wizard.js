// Assistants pas à pas. Un formulaire `data-wizard="create|edit"` dont les étapes sont des <fieldset data-step="Nom court">
// (macros `f.step` de _forms.html). Sans JavaScript, les étapes s'affichent à la suite et le formulaire s'envoie tel quel :
// l'assistant n'ajoute et ne renomme aucun champ envoyé au serveur.
//   data-wizard="create" : on avance étape par étape ; "edit" : on va directement à l'étape voulue.
//   <textarea data-list="route|person|domain|network"> : remplacée par des lignes de champs, une case par information.
//   <input data-above="nom"> : doit être supérieur au champ `nom`.
(() => {
  const DOMAIN = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/i;
  const domain = (value) => DOMAIN.test(value) ? '' : 'Nom de domaine attendu, par exemple exemple.fr';
  const LISTS = {
    route: {
      add: 'Ajouter un domaine',
      columns: [
        { key: 'domain', label: 'Domaine', placeholder: 'exemple.fr', required: true, unique: true, check: domain },
        { key: 'host', label: 'Serveur qui reçoit le courrier', placeholder: 'mail.exemple.fr', required: true,
          check: (v) => /\s/.test(v) || v.includes('://') ? 'Nom ou adresse IP du serveur, sans espace ni « https:// »' : '' },
        { key: 'port', label: 'Port', placeholder: '25', type: 'number', min: 1, max: 65535 },
      ],
      parse: (line) => {
        const [name, relay = ''] = line.split(/\s+/);
        const found = relay.match(/^(\[[^\]]*\]|[^:]*)(?::(\d+))?$/);
        return { domain: name, host: found ? found[1] : relay, port: found ? found[2] || '' : '' };
      },
      format: (v) => `${v.domain} ${v.host}${v.port ? `:${v.port}` : ''}`,
      show: (line) => line.replace(/\s+/, ' → '),
    },
    person: {
      add: 'Ajouter une personne',
      columns: [
        { key: 'name', label: 'Prénom et nom', placeholder: 'Jean Dupont', required: true },
        { key: 'address', label: 'Adresse', placeholder: 'jean.dupont@exemple.fr', type: 'email', required: true },
      ],
      parse: (line) => {
        const cut = line.lastIndexOf(';');
        return cut < 0 ? { name: line, address: '' } : { name: line.slice(0, cut).trim(), address: line.slice(cut + 1).trim() };
      },
      format: (v) => `${v.name} ; ${v.address}`,
    },
    domain: { add: 'Ajouter un domaine', columns: [{ key: 'value', label: 'Domaine', placeholder: 'banque-exemple.fr', check: domain }],
      parse: (line) => ({ value: line }), format: (v) => v.value },
    network: { add: 'Ajouter un réseau', columns: [{ key: 'value', label: 'Adresse ou réseau', placeholder: '10.0.0.0/24' }],
      parse: (line) => ({ value: line }), format: (v) => v.value },
  };

  const make = (tag, attributes = {}, ...children) => {
    const node = document.createElement(tag);
    Object.entries(attributes).forEach(([key, value]) => node.setAttribute(key, value));
    node.append(...children);
    return node;
  };

  // ------------------------------------------------------------------ listes : une ligne de champs par élément
  function listEditor(area) {
    const kind = LISTS[area.dataset.list];
    if (!kind) return;
    const box = make('div', { class: `rows cols-${kind.columns.length}` });
    const head = make('div', { class: 'rows-row rows-head', 'aria-hidden': 'true' });
    kind.columns.forEach((column) => head.append(make('span', {}, column.label)));
    const body = make('div');
    const add = make('button', { type: 'button', class: 'btn small-btn' }, kind.add);
    box.append(head, body, add);

    const rows = () => [...body.children].map((row) => Object.fromEntries(
      [...row.querySelectorAll('input')].map((input) => [input.dataset.key, input.value.trim()])));
    const sync = () => {
      area.value = rows().filter((values) => Object.values(values).some(Boolean)).map(kind.format).join('\n');
    };
    const addRow = (values = {}) => {
      const row = make('div', { class: 'rows-row' });
      kind.columns.forEach((column) => {
        const input = make('input', { type: column.type || 'text', 'data-key': column.key, placeholder: column.placeholder, autocomplete: 'off', spellcheck: 'false' });
        ['min', 'max'].forEach((limit) => { if (column[limit] !== undefined) input.setAttribute(limit, column[limit]); });
        input.value = values[column.key] || '';
        input.rowRule = () => {
          const used = [...row.querySelectorAll('input')].some((other) => other.value.trim());
          const value = input.value.trim();
          if (column.required && used && !value) return `À remplir : ${column.label.toLowerCase()}`;
          if (column.unique && value) {
            const same = [...body.querySelectorAll(`input[data-key="${column.key}"]`)].filter((other) => other.value.trim().toLowerCase() === value.toLowerCase());
            if (same.indexOf(input) > 0) return `Déjà dans la liste : ${value}`;
          }
          return value && column.check ? column.check(value) : '';
        };
        row.append(make('label', { class: 'cell' }, make('span', {}, column.label), input));   // libellé visible sur petit écran
      });
      const remove = make('button', { type: 'button', class: 'iconbtn', 'aria-label': 'Retirer la ligne', title: 'Retirer' }, '✕');
      remove.addEventListener('click', () => {
        row.remove();
        if (!body.children.length) addRow();
        sync();
      });
      row.append(remove);
      body.append(row);
      return row;
    };
    area.value.split('\n').map((line) => line.trim()).filter((line) => line && !line.startsWith('#'))
      .forEach((line) => addRow(kind.parse(line)));
    if (!body.children.length) addRow();
    body.addEventListener('input', (event) => { event.target.setCustomValidity(''); sync(); });
    add.addEventListener('click', () => addRow().querySelector('input').focus());
    area.hidden = true;
    area.after(box);
    area.closest('.field')?.classList.add('has-rows');
  }

  // ------------------------------------------------------------------ assistant
  const fieldsOf = (step) => [...step.querySelectorAll('input, select, textarea')].filter((field) => {
    if (field.disabled || ['hidden', 'submit', 'button'].includes(field.type)) return false;
    // Une liste en lignes masque sa zone de texte d'origine : elle compte quand même. Un bloc data-show-if masqué, non.
    const masked = (field.dataset.list ? field.parentElement : field).closest('[hidden]');
    return !masked || masked === step;
  });

  function firstInvalid(form, step) {
    return fieldsOf(step).find((field) => {
      let message = field.rowRule ? field.rowRule() : '';
      const other = field.dataset.above && form.elements[field.dataset.above];
      if (other && field.value !== '' && other.value !== '' && Number(field.value) <= Number(other.value)) {
        const label = form.querySelector(`label[for="${other.id}"]`);
        message = `Doit être supérieur à « ${label ? label.textContent.trim() : field.dataset.above} » (${other.value})`;
      }
      field.setCustomValidity(message);
      return !field.checkValidity();
    });
  }

  function summaryOf(form, field) {
    const label = (field.id && form.querySelector(`label[for="${field.id}"]`)) || field.closest('label');
    const name = label ? label.textContent.trim() : field.getAttribute('aria-label') || field.name;
    let value = field.value.trim();
    let changed = field.type === 'number' ? Number(field.value) !== Number(field.defaultValue) : field.value !== field.defaultValue;
    if (field.type === 'checkbox') {
      value = field.checked ? 'Oui' : 'Non';
      changed = field.checked !== field.defaultChecked;
    } else if (field.type === 'radio') {
      if (!field.checked) return null;
      value = name;
      changed = !field.defaultChecked;
    } else if (field.tagName === 'SELECT') {
      const chosen = [...field.selectedOptions];
      value = chosen.map((option) => option.textContent.trim()).join(', ');
      changed = [...field.options].some((option) => option.selected !== option.defaultSelected)
        && [...field.options].some((option) => option.defaultSelected);
    } else if (field.type === 'password') {
      value = field.value ? 'Nouvelle valeur' : 'Inchangé';
    } else if (field.dataset.list) {
      const kind = LISTS[field.dataset.list];
      value = field.value.split('\n').filter(Boolean).map(kind?.show || ((line) => line)).join('\n');
    }
    const question = field.type === 'radio' ? field.closest('fieldset')?.querySelector('legend')?.textContent.trim() : '';
    return { name: question || name, value: value || 'Aucune valeur', changed };
  }

  function wizard(form) {
    const steps = [...form.querySelectorAll(':scope > [data-step]')];
    const actions = form.querySelector(':scope > .form-actions');
    const submit = actions?.querySelector('button[type=submit]');
    if (!steps.length || !submit) return;
    const edit = form.dataset.wizard === 'edit';
    const review = make('div', { class: 'review' });
    const last = make('fieldset', { 'data-step': 'Vérifier' }, make('legend', {}, 'Vérifiez avant d\'enregistrer'), review);
    actions.before(last);
    steps.push(last);

    const list = make('ol', { class: 'wizard-steps', 'aria-label': 'Étapes' });
    const buttons = steps.map((step, index) => {
      const button = make('button', { type: 'button' }, make('span', { class: 'n', 'aria-hidden': 'true' }, String(index + 1)),
        make('span', { class: 't' }, step.dataset.step));
      button.addEventListener('click', () => go(index));
      list.append(make('li', {}, button));
      return button;
    });
    steps[0].before(list);
    const previous = make('button', { type: 'button', class: 'btn' }, 'Précédent');
    const next = make('button', { type: 'button', class: 'primary' }, 'Suivant');
    submit.before(previous, next);
    let current = 0;
    let reached = edit ? steps.length - 1 : 0;

    function fillReview() {
      review.replaceChildren();
      steps.slice(0, -1).forEach((step, index) => {
        const change = make('button', { type: 'button', class: 'btn small-btn' }, 'Modifier');
        change.addEventListener('click', () => show(index, true));
        const lines = make('dl');
        fieldsOf(step).filter((field) => field.name).forEach((field) => {
          const line = summaryOf(form, field);
          if (!line) return;
          const data = make('dd', {}, line.value);
          if (edit && line.changed) data.append(make('span', { class: 'pill changed' }, 'modifié'));
          lines.append(make('dt', {}, line.name), data);
        });
        review.append(make('section', {}, make('header', {}, make('h3', {}, step.dataset.step), change), lines));
      });
    }

    function show(index, focus) {
      current = index;
      reached = Math.max(reached, index);
      if (index === steps.length - 1) fillReview();
      steps.forEach((step, position) => { step.hidden = position !== index; });
      buttons.forEach((button, position) => {
        button.disabled = position > reached;
        button.classList.toggle('done', position < index);
        if (position === index) button.setAttribute('aria-current', 'step'); else button.removeAttribute('aria-current');
      });
      previous.hidden = index === 0;
      next.hidden = index === steps.length - 1;
      submit.hidden = index !== steps.length - 1;
      list.scrollLeft = buttons[index].offsetLeft - list.clientWidth / 3;
      if (focus) (fieldsOf(steps[index])[0] || submit).focus();
    }

    // Aller à une étape : les étapes traversées vers l'avant doivent être justes.
    function go(target) {
      for (let index = current; index < target; index += 1) {
        const wrong = firstInvalid(form, steps[index]);
        if (wrong) {
          show(index);
          wrong.reportValidity();
          return;
        }
      }
      show(target, true);
    }

    previous.addEventListener('click', () => show(current - 1, true));
    next.addEventListener('click', () => go(current + 1));
    form.addEventListener('keydown', (event) => {          // Entrée avance d'une étape au lieu d'envoyer un formulaire incomplet
      if (event.key === 'Enter' && event.target.tagName === 'INPUT' && current < steps.length - 1) {
        event.preventDefault();
        go(current + 1);
      }
    });
    form.addEventListener('input', (event) => { if (!event.target.rowRule) event.target.setCustomValidity?.(''); });
    form.noValidate = true;                                  // les bulles d'une étape masquée ne s'afficheraient pas
    form.addEventListener('submit', (event) => {
      const index = steps.findIndex((step) => firstInvalid(form, step));
      if (index < 0) return;
      event.preventDefault();
      show(index);
      firstInvalid(form, steps[index]).reportValidity();
    }, true);
    form.classList.add('wizard-on');
    show(0);
  }

  document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('textarea[data-list]').forEach(listEditor);
    document.querySelectorAll('form[data-wizard]').forEach(wizard);
  });
})();
