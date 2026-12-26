// Assistants pas à pas. Un formulaire `data-wizard="create|edit"` dont les étapes sont des <fieldset data-step="Nom court">
// (macros `f.step` de _forms.html). Sans JavaScript, les étapes s'affichent à la suite et le formulaire s'envoie tel quel :
// l'assistant n'ajoute et ne renomme aucun champ envoyé au serveur.
//   data-wizard="create" : on avance étape par étape ; "edit" : on va directement à l'étape voulue.
//   <textarea data-list="route|person|domain|network"> : remplacée par des lignes de champs, une case par information.
//   <input data-above="nom"> : doit être supérieur au champ `nom`.
//   <textarea data-either="nom"> : ce champ ou le champ `nom` doit être rempli.
//   <fieldset data-need-one> : au moins une case cochée.
//   <table data-more="Ajouter…"> : lignes de champs répétées, avec une ligne vide ; on ajoute et on retire des lignes.
// Récapitulatif : les cases d'un <fieldset> à légende forment une ligne, une rangée de tableau aussi. data-review="row" réunit
// les champs d'un bloc (nommé par aria-labelledby), data-review="rows" ses éléments `.list-row`, data-review="no" les écarte.
//   <fieldset data-step="Vérifier" data-review-step> : dernière étape propre à la page, complétée par le récapitulatif.
(() => {
  const DOMAIN = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/i;
  const domain = (value) => DOMAIN.test(value) ? '' : 'Nom de domaine attendu, par exemple exemple.fr';
  const address = (value) => /^[^\s@,;<>]+@[^\s@,;<>]+\.[^\s@,;<>]{2,}$/.test(value) ? '' : 'Adresse attendue, par exemple marie@exemple.fr';
  const ip = (value) => /^(\d{1,3}(\.\d{1,3}){3}|[0-9a-f]*:[0-9a-f:.]+)(\/\d{1,3})?$/i.test(value) ? '' : 'Adresse IP ou réseau attendu, par exemple 203.0.113.10 ou 203.0.113.0/24';
  const single = (add, label, placeholder, check) => ({ add, columns: [{ key: 'value', label, placeholder, check, unique: true }], parse: (line) => ({ value: line }), format: (v) => v.value });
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
    address: single('Ajouter une adresse', 'Adresse', 'marie@exemple.fr', address),
    party: single('Ajouter une ligne', 'Adresse ou domaine', 'partenaire.fr', (v) => v.includes('@') && !v.startsWith('@') ? address(v) : domain(v.replace(/^@/, '')) && 'Adresse (compta@client.fr) ou domaine (client.fr) attendu'),
    ip: single('Ajouter une adresse', 'Adresse IP ou réseau', '203.0.113.0/24', ip),
    origin: single('Ajouter une ligne', 'Adresse, domaine ou réseau IP', 'pourriel.example', (v) => {
      if (v.includes('@') && !v.startsWith('@')) return address(v);
      return ip(v) && domain(v.replace(/^@/, '')) && 'Adresse, domaine ou réseau IP attendu';
    }),
    entry: {
      add: 'Ajouter une entrée',
      columns: [
        { key: 'value', label: 'Entrée', required: true, unique: true },
        { key: 'comment', label: 'Commentaire', placeholder: 'Facultatif' },
      ],
      parse: (line) => {
        const cut = line.indexOf('#');
        return cut < 0 ? { value: line, comment: '' } : { value: line.slice(0, cut).trim(), comment: line.slice(cut + 1).trim() };
      },
      format: (v) => v.comment ? `${v.value}  # ${v.comment}` : v.value,
    },
    extension: single('Ajouter une extension', 'Extension', 'exe', (v) => /^\.?[a-z0-9][a-z0-9_+-]{0,19}$/i.test(v) ? '' : 'Extension seule attendue, par exemple exe'),
    filename: single('Ajouter un nom', 'Nom de fichier', 'facture_*.zip'),
    hash: {
      add: 'Ajouter une empreinte',
      columns: [
        { key: 'sha256', label: 'Empreinte SHA-256', placeholder: '64 caractères, de 0 à 9 et de a à f', required: true, unique: true,
          check: (v) => /^[0-9a-f]{64}$/i.test(v) ? '' : `Une empreinte SHA-256 compte 64 caractères, de 0 à 9 et de a à f (${v.length} saisis)` },
        { key: 'note', label: 'Note', placeholder: 'Facultatif' },
      ],
      parse: (line) => {
        const [digest, ...note] = line.split(/\s+/);
        return { sha256: digest, note: note.join(' ') };
      },
      format: (v) => `${v.sha256} ${v.note}`.trim(),
      show: (line) => line.replace(/^(\S{12})\S+/, '$1…'),
    },
    zone: {
      add: 'Ajouter un domaine interne',
      columns: [
        { key: 'zone', label: 'Domaine', placeholder: 'corp.exemple.fr', required: true, unique: true, check: (v) => v === '.' ? '' : domain(v) && 'Domaine attendu, par exemple corp.exemple.fr' },
        { key: 'first', label: 'Serveur DNS', placeholder: '10.0.0.53', required: true },
        { key: 'others', label: 'Serveur de secours', placeholder: 'Facultatif' },
      ],
      parse: (line) => {
        const [zone, first = '', ...others] = line.replace(/,/g, ' ').split(/\s+/);
        return { zone, first, others: others.join(' ') };
      },
      format: (v) => `${v.zone} ${v.first} ${v.others}`.trim(),
      show: (line) => line.replace(/\s+/, ' → '),
    },
    server: single('Ajouter un serveur', 'Adresse du serveur', '10.0.0.53'),
    url: single('Ajouter une adresse', 'Adresse', 'https://', (v) => /^https?:\/\/\S+$/i.test(v) ? '' : 'Adresse complète attendue, commençant par https://'),
    word: single('Ajouter une ligne', 'Mot ou expression', 'bulletin de paie'),
    header: single('Ajouter un en-tête', 'En-tête', 'X-Originating-IP', (v) => /^[\w-]+$/.test(v) ? '' : 'Nom d\'en-tête seul, sans espace ni « : »'),
    value: single('Ajouter une valeur', 'Valeur', ''),
  };
  const PASTE_LIMIT = 300;                                    // au-delà, la zone de texte reste plus rapide que des lignes de champs

  const make = (tag, attributes = {}, ...children) => {
    const node = document.createElement(tag);
    Object.entries(attributes).forEach(([key, value]) => node.setAttribute(key, value));
    node.append(...children);
    return node;
  };

  // ------------------------------------------------------------------ listes : une ligne de champs par élément
  function listEditor(area) {
    const kind = LISTS[area.dataset.list];
    const lines = area.value.split('\n').map((line) => line.trim()).filter((line) => line && !line.startsWith('#'));
    if (!kind || lines.length > PASTE_LIMIT) return;
    const box = make('div', { class: `rows cols-${kind.columns.length} rows-${area.dataset.list}` });
    const needed = area.required;                             // au moins une ligne ; la zone masquée, elle, ne peut rien signaler
    area.required = false;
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
        const input = make('input', { type: column.type || 'text', 'data-key': column.key, placeholder: (kind.columns.length === 1 && area.placeholder) || column.placeholder || '', autocomplete: 'off', spellcheck: 'false' });
        ['min', 'max'].forEach((limit) => { if (column[limit] !== undefined) input.setAttribute(limit, column[limit]); });
        input.value = values[column.key] || '';
        input.rowRule = () => {
          const used = [...row.querySelectorAll('input')].some((other) => other.value.trim());
          const value = input.value.trim();
          if (needed && !used && row === body.firstElementChild && !area.value.trim()) return `À remplir : ${column.label.toLowerCase()}`;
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
        area.dispatchEvent(new Event('input', { bubbles: true }));
      });
      row.append(remove);
      body.append(row);
      return row;
    };
    lines.forEach((line) => addRow(kind.parse(line)));
    if (!body.children.length) addRow();
    body.addEventListener('paste', (event) => {               // plusieurs lignes collées : une rangée chacune
      const pasted = event.clipboardData.getData('text').split(/\r?\n/).map((line) => line.trim()).filter(Boolean);
      if (pasted.length < 2 || pasted.length > 1000) return;
      event.preventDefault();
      const row = event.target.closest('.rows-row');
      pasted.forEach((line) => addRow(kind.parse(line)));
      if (![...row.querySelectorAll('input')].some((input) => input.value.trim())) row.remove();
      sync();
      area.dispatchEvent(new Event('input', { bubbles: true }));
    });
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
      const either = field.dataset.either && form.elements[field.dataset.either];
      if (either && !field.value.trim() && !either.value) message = `À remplir, ou bien : ${nameOf(form, either).toLowerCase()}`;
      const group = field.type === 'checkbox' && field.closest('fieldset[data-need-one]');
      if (group && group.querySelector('input') === field && !group.querySelector('input:checked')) message = 'Cochez au moins une case';
      field.setCustomValidity(message);
      return !field.checkValidity();
    });
  }

  // ------------------------------------------------------------------ récapitulatif
  const textOf = (node) => {
    if (!node) return '';
    const copy = node.cloneNode(true);
    copy.querySelectorAll('input, select, textarea').forEach((field) => field.remove());
    return copy.textContent.replace(/\s+/g, ' ').trim();
  };
  const titleOf = (node) => textOf(document.getElementById(node.getAttribute('aria-labelledby'))) || node.getAttribute('aria-label') || '';

  function nameOf(form, field) {
    const label = field.id && form.querySelector(`label[for="${CSS.escape(field.id)}"]`);
    return textOf(label) || titleOf(field) || textOf(field.closest('label')) || field.name;
  }

  function isChanged(field) {
    if (field.type === 'checkbox' || field.type === 'radio') return field.checked !== field.defaultChecked;
    if (field.type === 'file') return false;
    if (field.tagName === 'SELECT') {
      const options = [...field.options];
      return options.some((option) => option.selected !== option.defaultSelected) && options.some((option) => option.defaultSelected);
    }
    return field.type === 'number' ? Number(field.value) !== Number(field.defaultValue) : field.value !== field.defaultValue;
  }

  function valueOf(field) {
    if (field.type === 'checkbox') return field.checked ? 'Oui' : 'Non';
    if (field.type === 'file') return [...field.files].map((file) => file.name).join('\n');
    if (field.type === 'password' || 'secret' in field.dataset) return field.value ? 'Nouvelle valeur' : (field.type === 'password' && field.placeholder ? 'Inchangé' : '');
    if (field.tagName === 'SELECT') return [...field.selectedOptions].map((option) => option.textContent.trim()).join(', ');
    let value = field.value.trim();
    if (field.dataset.list) value = value.split('\n').filter(Boolean).map(LISTS[field.dataset.list]?.show || ((line) => line)).join('\n');
    if (value.length > 600) value = `${value.slice(0, 600)}…`;
    const cell = value && field.type === 'number' && field.closest('td[data-label]');
    if (cell) return `${cell.dataset.label.toLowerCase()} : ${value}`;
    const unit = value && field.closest('.with-unit')?.querySelector('.unit');
    if (!unit) return value;
    return unit.compareDocumentPosition(field) & Node.DOCUMENT_POSITION_FOLLOWING ? `${textOf(unit)} ${value}` : `${value} ${textOf(unit)}`;
  }

  // Une rangée de champs en une ligne ; '' si elle est vide ou si sa case n'est pas cochée.
  function rowText(form, fields) {
    const [first, ...others] = fields;
    if (first.type === 'checkbox' ? !first.checked : !first.value.trim()) return '';
    return [first.type === 'checkbox' ? nameOf(form, first) : valueOf(first), ...others.map(valueOf)].filter(Boolean).join(', ');
  }

  // Les lignes du récapitulatif d'une étape : { name, value, changed }.
  function linesOf(form, step) {
    const groups = new Map();
    fieldsOf(step).filter((field) => field.name && !field.closest('[data-review=no]')).forEach((field) => {
      const nested = ['checkbox', 'radio'].includes(field.type) && field.closest('fieldset');
      const block = field.closest('[data-review=row], [data-review=rows], table') || (nested && nested !== step && nested.querySelector('legend') ? nested : field);
      const key = step.contains(block) ? block : field;
      groups.set(key, [...(groups.get(key) || []), field]);
    });
    return [...groups].map(([block, fields]) => {
      const changed = fields.some(isChanged);
      if (block.tagName === 'FIELDSET' && !block.dataset.review) {
        const chosen = fields.filter((field) => field.checked).map((field) => nameOf(form, field));
        const left = fields.filter((field) => !field.checked).map((field) => nameOf(form, field));
        const short = chosen.length <= 2 || chosen.join(', ').length <= 260 ? chosen.join(', ') || 'Aucun choix' : `${chosen.length} sur ${fields.length}${left.length && left.length <= 3 ? `, sauf : ${left.join(', ')}` : ''}`;
        return { name: textOf(block.querySelector('legend')), value: short, changed };
      }
      if (block.tagName === 'TABLE' || block.dataset.review === 'rows') {
        const rows = new Map();
        fields.forEach((field) => {
          const row = field.closest('tr, .list-row, .hdr-row') || block;
          rows.set(row, [...(rows.get(row) || []), field]);
        });
        return { name: titleOf(block), value: [...rows.values()].map((row) => rowText(form, row)).filter(Boolean).join('\n'), changed };
      }
      if (block.dataset.review === 'row') return { name: titleOf(block), value: fields.map(valueOf).filter(Boolean).join(', '), changed };
      if (block.type === 'radio') return block.checked ? { name: nameOf(form, block), value: 'Oui', changed } : null;
      const fallback = block.type === 'number' && block.placeholder ? `Par défaut (${block.placeholder})` : '';
      return { name: nameOf(form, block), value: valueOf(block) || fallback, changed };
    }).filter(Boolean);
  }

  // ------------------------------------------------------------------ tableaux à lignes répétées
  function growTable(table) {
    const body = table.tBodies[0];
    const blank = [...body.rows].filter((row) => !row.querySelector('input').value.trim());
    if (!blank.length) return;
    const model = blank[0].cloneNode(true);
    const arm = (row) => {
      const remove = make('button', { type: 'button', class: 'iconbtn', 'aria-label': 'Retirer la ligne', title: 'Retirer' }, '✕');
      remove.addEventListener('click', () => {
        row.remove();
        if (!body.rows.length) append();
        body.dispatchEvent(new Event('input', { bubbles: true }));
      });
      row.append(make('td', { class: 'row-remove' }, remove));
      return row;
    };
    const append = () => {
      const row = arm(model.cloneNode(true));
      body.append(row);
      return row;
    };
    blank.slice(body.rows.length > blank.length ? 0 : 1).forEach((row) => row.remove());   // une ligne vide seulement si rien n'est saisi
    [...body.rows].forEach(arm);
    table.tHead?.rows[0].append(make('th'));
    const add = make('button', { type: 'button', class: 'btn small-btn' }, table.dataset.more);
    add.addEventListener('click', () => append().querySelector('input').focus());
    table.after(add);
  }

  // ------------------------------------------------------------------ étapes
  function wizard(form) {
    const steps = [...form.querySelectorAll(':scope > [data-step]')];
    const actions = form.querySelector(':scope > .form-actions');
    const submits = [...(actions?.querySelectorAll('button[type=submit]') || [])];
    const submit = submits[0];
    if (!steps.length || !submit) return;
    const edit = form.dataset.wizard === 'edit';
    const review = make('div', { class: 'review' });
    const own = steps.find((step) => 'reviewStep' in step.dataset);
    if (own) own.append(review);
    else {
      const last = make('fieldset', { 'data-step': 'Vérifier' }, make('legend', {}, 'Vérifiez avant de valider'), review);
      actions.before(last);
      steps.push(last);
    }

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
        linesOf(form, step).forEach((line) => {
          const data = make('dd', {}, line.value || 'Aucune valeur');
          if (edit && line.changed) data.append(make('span', { class: 'pill changed' }, 'modifié'));
          lines.append(make('dt', {}, line.name), data);
        });
        if (!lines.children.length) return;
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
      submits.forEach((button) => { button.hidden = index !== steps.length - 1; });
      list.scrollLeft = buttons[index].offsetLeft - list.clientWidth / 3;
      if (!focus) return;
      const first = fieldsOf(steps[index]).find((field) => !field.dataset.list && field.offsetParent) || (index === steps.length - 1 ? submit : next);
      first.focus({ preventScroll: true });
      if (list.getBoundingClientRect().top < 60 || first.getBoundingClientRect().bottom > window.innerHeight) list.scrollIntoView({ block: 'start' });
    }

    function refuse(index, field) {
      show(index);
      for (let box = field.closest('details'); box; box = box.parentElement.closest('details')) box.open = true;
      field.reportValidity();
    }

    // Aller à une étape : les étapes traversées vers l'avant doivent être justes.
    function go(target) {
      for (let index = current; index < target; index += 1) {
        const wrong = firstInvalid(form, steps[index]);
        if (wrong) {
          refuse(index, wrong);
          return;
        }
      }
      show(target, true);
    }

    previous.addEventListener('click', () => show(current - 1, true));
    next.addEventListener('click', () => go(current + 1));
    form.addEventListener('keydown', (event) => {          // Entrée avance d'une étape au lieu d'envoyer un formulaire incomplet
      if (event.key === 'Enter' && !event.defaultPrevented && event.target.tagName === 'INPUT' && current < steps.length - 1) {
        event.preventDefault();
        go(current + 1);
      }
    });
    form.addEventListener('input', (event) => {
      if (!event.target.rowRule) event.target.setCustomValidity?.('');
      event.target.closest('fieldset[data-need-one]')?.querySelector('input').setCustomValidity('');
    });
    form.noValidate = true;                                  // les bulles d'une étape masquée ne s'afficheraient pas
    form.addEventListener('submit', (event) => {
      const index = steps.findIndex((step) => firstInvalid(form, step));
      if (index < 0) return;
      event.preventDefault();
      refuse(index, firstInvalid(form, steps[index]));
    }, true);
    form.classList.add('wizard-on');
    show(0);
  }

  document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('textarea[data-list]').forEach(listEditor);
    document.querySelectorAll('table[data-more]').forEach(growTable);
    document.querySelectorAll('form[data-wizard]').forEach(wizard);
  });
})();
