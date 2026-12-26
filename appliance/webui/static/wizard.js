// Assistants pas à pas. Un formulaire `data-wizard="create|edit"` dont les étapes sont des <fieldset data-step="Nom court">
// (macros `f.step` de _forms.html). Sans JavaScript, les étapes s'affichent à la suite et le formulaire s'envoie tel quel :
// l'assistant n'ajoute et ne renomme aucun champ envoyé au serveur.
//   data-wizard="create" : on avance étape par étape ; "edit" : on va directement à l'étape voulue.
//   <textarea data-list="route|person|domain|network"> : remplacée par des lignes de champs, une case par information.
//   <input data-above="nom"> : doit être supérieur au champ `nom`. data-same="nom" : doit lui être identique.
//   data-needed="case" : obligatoire quand la case `case` est cochée (« * » : toujours). <fieldset data-one="message"> : au moins une case.
//   <table class="edit-table" data-grow="Ajouter…"> : lignes de champs répétées, avec boutons d'ajout et de retrait.
//   <form data-review="off"> : pas de récapitulatif (formulaire court, mots de passe) ; data-review="nom" sur un champ : son nom au récapitulatif.
(() => {
  const DOMAIN = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/i;
  const domain = (value) => DOMAIN.test(value) ? '' : 'Nom de domaine attendu, par exemple exemple.fr';
  const NETWORK = /^((\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?|[0-9a-f:]*:[0-9a-f:.]*(\/\d{1,3})?)$/i;
  const network = (value) => NETWORK.test(value) ? '' : 'Adresse IP ou réseau attendu, par exemple 192.0.2.10 ou 192.0.2.0/24';
  const EMAIL = /^[^\s@<>;,]+@[^\s@<>;,]+\.[^\s@<>;,]+$/;
  const email = (value) => EMAIL.test(value) ? '' : 'Adresse de messagerie attendue, par exemple marie@exemple.fr';
  const host = (value) => /[\s/]|:\/\//.test(value) ? 'Nom ou adresse IP du serveur, sans espace ni « https:// »' : '';
  const target = (value) => {                              // adresse, domaine ou « groupe:identifiant » choisi dans les suggestions
    if (/^groupe:\S+$/i.test(value)) return '';
    return value.includes('@') ? email(value) : domain(value) && 'Adresse, domaine ou groupe attendu, par exemple marie@exemple.fr ou exemple.fr';
  };
  const CHECKS = { domain, email, host, network };
  const single = (add, label, placeholder, check, more = {}) => ({ add, columns: [{ key: 'value', label, placeholder, check, unique: true, ...more }],
    parse: (line) => ({ value: line }), format: (v) => v.value });
  const MAX_ROWS = 300;                                    // au-delà, la zone de texte reste plus pratique (et plus légère)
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
    network: { add: 'Ajouter un réseau', columns: [{ key: 'value', label: 'Adresse ou réseau', placeholder: '10.0.0.0/24', check: network }],
      parse: (line) => ({ value: line }), format: (v) => v.value },
    email: single('Ajouter une adresse', 'Adresse', 'admin@exemple.fr', email, { type: 'email' }),
    host: single('Ajouter un nom', 'Nom d\'hôte', 'mx.exemple.fr', host),
    target: single('Ajouter une exclusion', 'Adresse, domaine ou groupe', 'robot@exemple.fr', target),
    exempt: single('Ajouter une exemption', 'Adresse IP, réseau, adresse ou domaine', 'partenaire.fr',
      (v) => network(v) && email(v) && domain(v) && 'Adresse IP, réseau, adresse de messagerie ou domaine attendu'),
    member: { ...single('Ajouter un membre', 'Adresse ou domaine', 'marie@exemple.fr', (v) => email(v) && domain(v) && 'Adresse (marie@exemple.fr) ou domaine (filiale.fr) attendu'),
      split: /[\n\r,;\t]+/, parse: (line) => ({ value: line.match(/<\s*([^<>\s]+@[^<>\s]+)\s*>/)?.[1] || line.replace(/^["' ]+|["' ]+$/g, '') }) },
    server: {
      add: 'Ajouter un serveur',
      columns: [
        { key: 'host', label: 'Serveur', placeholder: 'mail2.exemple.fr', required: true, check: host },
        { key: 'port', label: 'Port', placeholder: '25', type: 'number', min: 1, max: 65535 },
      ],
      parse: (line) => {
        const found = line.match(/^(\[[^\]]*\]|[^:]*)(?::(\d+))?$/);
        return { host: found ? found[1] : line, port: found ? found[2] || '' : '' };
      },
      format: (v) => `${v.host}${v.port ? `:${v.port}` : ''}`,
    },
    redirect: {
      add: 'Ajouter une boîte partagée',
      columns: [
        { key: 'from', label: 'Liste ou boîte partagée', placeholder: 'contact@exemple.fr', type: 'email', required: true, unique: true, check: email },
        { key: 'to', label: 'Responsable qui reçoit le résumé', placeholder: 'marie@exemple.fr', type: 'email', required: true, check: email },
      ],
      parse: (line) => { const [from, to = ''] = line.split('->'); return { from: from.trim(), to: to.trim() }; },
      format: (v) => `${v.from} -> ${v.to}`,
      show: (line) => line.replace('->', '→'),
    },
    language: {
      add: 'Ajouter un cas',
      columns: [
        { key: 'target', label: 'Domaine, adresse ou groupe', placeholder: 'exemple.com', required: true, unique: true, check: target },
        { key: 'lang', label: 'Langue', options: [['en', 'Anglais'], ['fr', 'Français']] },
      ],
      parse: (line) => { const [name, lang = ''] = line.split('='); return { target: name.trim(), lang: lang.trim().toLowerCase() }; },
      format: (v) => `${v.target} = ${v.lang}`,
      show: (line) => line.replace(/ = en$/, ' : anglais').replace(/ = fr$/, ' : français'),
    },
    people: {
      add: 'Ajouter une personne',
      columns: [
        { key: 'address', label: 'Adresse', placeholder: 'marie@exemple.fr', type: 'email', required: true, unique: true, check: email },
        { key: 'name', label: 'Nom (facultatif)', placeholder: 'Marie Curie', check: (v) => /[;#]/.test(v) ? 'Le nom ne peut contenir ni « ; » ni « # »' : '' },
        { key: 'aliases', label: 'Autres adresses (facultatif)', placeholder: 'm.curie@exemple.fr',
          check: (v) => v.split(/[\s,]+/).filter(Boolean).map(email).find(Boolean) || '' },
      ],
      parse: (line) => { const [address, name = '', aliases = ''] = line.split(';').map((part) => part.trim()); return { address, name, aliases }; },
      format: (v) => [v.address, v.name, v.aliases.split(/[\s,]+/).filter(Boolean).join(', ')].join(' ; ').replace(/( ; )+$/, ''),
      show: (line) => line.split(';').map((part) => part.trim()).filter(Boolean).join(' · '),
    },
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
    const given = area.value.split('\n').map((line) => line.trim()).filter((line) => line && !line.startsWith('#'));
    if (given.length > MAX_ROWS) return;
    if (area.required) { area.required = false; area.dataset.needed = '*'; }
    const box = make('div', { class: `rows cols-${kind.columns.length} rows-${area.dataset.list}` });
    const head = make('div', { class: 'rows-row rows-head', 'aria-hidden': 'true' });
    kind.columns.forEach((column) => head.append(make('span', {}, column.label)));
    const body = make('div');
    const add = make('button', { type: 'button', class: 'btn small-btn' }, kind.add);
    box.append(head, body, add);

    const rows = () => [...body.children].map((row) => Object.fromEntries(
      [...row.querySelectorAll('input, select')].map((input) => [input.dataset.key, input.value.trim()])));
    const typed = (values) => kind.columns.some((column) => !column.options && values[column.key]);
    const sync = () => {
      area.value = rows().filter(typed).map(kind.format).join('\n');
    };
    const addRow = (values = {}) => {
      const row = make('div', { class: 'rows-row' });
      kind.columns.forEach((column) => {
        const input = column.options ? make('select', { 'data-key': column.key }, ...column.options.map(([value, text]) => make('option', { value }, text)))
          : make('input', { type: column.type || 'text', 'data-key': column.key, placeholder: (kind.columns.length === 1 && area.placeholder.split('\n')[0]) || column.placeholder || '', autocomplete: 'off', spellcheck: 'false' });
        ['min', 'max'].forEach((limit) => { if (column[limit] !== undefined) input.setAttribute(limit, column[limit]); });
        if (!column.options) input.value = values[column.key] || '';
        else if (values[column.key]) input.value = values[column.key];
        if (area.dataset.suggest && column === kind.columns[0]) input.setAttribute('list', area.dataset.suggest);
        input.rowRule = () => {
          const used = [...row.querySelectorAll('input')].some((other) => other.value.trim());
          const value = input.value.trim();
          if (!value && column === kind.columns[0] && row === body.firstElementChild && !area.value && isNeeded(area)) return `À remplir : ${column.label.toLowerCase()}`;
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
    given.forEach((line) => addRow(kind.parse(line)));
    if (!body.children.length) addRow();
    body.addEventListener('input', (event) => { event.target.setCustomValidity(''); sync(); });
    add.addEventListener('click', () => addRow().querySelector('input').focus());
    // Coller plusieurs lignes (tableur, messagerie) : une ligne de champs par élément.
    body.addEventListener('paste', (event) => {
      const parts = (event.clipboardData?.getData('text') || '').split(kind.split || /[\n\r]+/).map((part) => part.trim()).filter(Boolean);
      if (parts.length < 2) return;
      event.preventDefault();
      if (!event.target.value.trim()) event.target.closest('.rows-row').remove();
      parts.slice(0, Math.max(0, MAX_ROWS - body.children.length)).forEach((part) => addRow(kind.parse(part.replace(/\t/g, ' ; '))));
      sync();
      area.dispatchEvent(new Event('change', { bubbles: true }));
    });
    area.closest('.field')?.querySelectorAll('[data-raw]').forEach((hint) => { hint.hidden = true; });   // la syntaxe ne sert plus
    area.hidden = true;
    area.after(box);
    area.closest('.field')?.classList.add('has-rows');
  }

  // ------------------------------------------------------------------ tableaux de champs répétés : ajouter, retirer
  function growing(box) {
    const body = box.tBodies?.[0] || box;
    const lines = () => [...body.children].filter((line) => line.matches('tr, [data-line]'));
    const key = (line) => line.querySelector('input');
    const max = Number(box.dataset.max) || 200;
    const model = lines().pop()?.cloneNode(true);
    if (!model) return;
    const add = make('button', { type: 'button', class: 'btn small-btn' }, box.dataset.grow);
    const refresh = () => { add.disabled = lines().length >= max; };
    const equip = (line) => {
      const first = key(line);
      first.rowRule = () => {
        const used = [...line.querySelectorAll('input:not([type=number])')].some((other) => other !== first && other.value.trim());
        if (used && !first.value.trim()) return `À remplir : ${(first.getAttribute('aria-label') || '').toLowerCase()}`;
        return '';
      };
      const remove = make('button', { type: 'button', class: 'iconbtn', 'aria-label': 'Retirer la ligne', title: 'Retirer' }, '✕');
      remove.addEventListener('click', () => {
        line.remove();
        if (!lines().length) append();
        refresh();
        body.dispatchEvent(new Event('change', { bubbles: true }));
      });
      line.append(line.tagName === 'TR' ? make('td', { class: 'act' }, remove) : remove);
    };
    const append = () => {
      const line = model.cloneNode(true);
      body.append(line);
      equip(line);
      return line;
    };
    lines().forEach((line, index) => { if (index && !key(line).value.trim()) line.remove(); else equip(line); });
    body.addEventListener('input', (event) => event.target.setCustomValidity(''));
    add.addEventListener('click', () => { key(append()).focus(); refresh(); });
    box.after(add);
    box.parentElement.querySelectorAll('[data-raw]').forEach((hint) => { hint.hidden = true; });
    refresh();
  }

  // ------------------------------------------------------------------ assistant
  const isNeeded = (field) => {
    const wanted = field.dataset.needed;
    return Boolean(wanted) && (wanted === '*' || Boolean(field.form?.elements[wanted]?.checked));
  };
  const asRows = (field) => Boolean(field.dataset.list && field.hidden);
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
      if (!message && !asRows(field) && isNeeded(field) && !field.value.trim()) message = 'À remplir';
      if (!message && field.value.trim() && CHECKS[field.dataset.check]) message = CHECKS[field.dataset.check](field.value.trim());
      if (field.dataset.same && field.value !== form.elements[field.dataset.same].value) message = 'Les deux saisies diffèrent';
      const choices = field.type === 'checkbox' && field.closest('[data-one]');
      if (choices && field === choices.querySelector('input[type=checkbox]:enabled') && !choices.querySelector('input:checked')) message = choices.dataset.one;
      field.setCustomValidity(message);
      return !field.checkValidity();
    });
  }

  const nameOf = (form, field) => {
    if (field.dataset.review) return field.dataset.review;
    const label = (field.id && form.querySelector(`label[for="${field.id}"]`)) || field.closest('label');
    if (label) {
      const fold = field.closest('details');                 // champs de même nom dans plusieurs volets : préciser lequel
      const name = (label.querySelector('strong') || label).textContent.trim();
      return fold && form.contains(fold) ? `${name} (${fold.querySelector('summary').textContent.trim().toLowerCase()})` : name;
    }
    const by = document.getElementById(field.getAttribute('aria-labelledby') || '');
    return by ? by.textContent.trim() : field.getAttribute('aria-label') || field.name;
  };
  const unitOf = (field) => field.parentElement.querySelector(':scope > .unit')?.textContent.trim() || '';
  const plainValue = (field) => {
    if (field.tagName === 'SELECT') return [...field.selectedOptions].map((option) => option.textContent.trim()).join(', ');
    const value = field.value.trim();
    return value && field.type === 'number' ? `${value} ${unitOf(field)}`.trim() : value;
  };
  const shorten = (lines) => lines.length > 12 ? [...lines.slice(0, 10), `… et ${lines.length - 10} autres`] : lines;

  function summaryOf(form, field) {
    const name = nameOf(form, field);
    let value = plainValue(field);
    let changed = field.type === 'number' ? Number(field.value) !== Number(field.defaultValue) : field.value !== field.defaultValue;
    if (field.type === 'checkbox') {
      value = field.checked ? 'Oui' : 'Non';
      changed = field.checked !== field.defaultChecked;
    } else if (field.type === 'radio') {
      if (!field.checked) return null;
      value = name;
      changed = !field.defaultChecked;
    } else if (field.tagName === 'SELECT') {
      changed = [...field.options].some((option) => option.selected !== option.defaultSelected)
        && [...field.options].some((option) => option.defaultSelected);
    } else if (field.type === 'password' || 'secret' in field.dataset) {      // un secret n'est jamais réaffiché
      value = field.value ? 'Nouvelle valeur' : field.placeholder.includes('enregistrée') ? 'Inchangé' : '';
    } else if (field.type === 'file') {
      value = [...field.files].map((file) => file.name).join(', ') || 'Aucun fichier';
      changed = field.files.length > 0;
    } else if (value.startsWith('-----BEGIN')) {
      const count = value.split('-----BEGIN').length - 1;
      value = `${count} élément${count > 1 ? 's' : ''} au format PEM`;
    } else if (field.dataset.list) {
      const kind = LISTS[field.dataset.list];
      value = shorten(field.value.split('\n').filter(Boolean).map(kind?.show || ((line) => line))).join('\n');
    }
    const question = field.type === 'radio' ? field.closest('fieldset')?.querySelector('legend')?.textContent.trim() : '';
    return { name: question || name, value: value || 'Aucune valeur', changed };
  }

  // Une ligne par champ, sauf ce qui se lit ensemble : cases d'un même choix, champs répétés, lignes d'un tableau.
  function reviewLines(form, step) {
    const out = [];
    const seen = new Set();
    const fields = fieldsOf(step).filter((field) => field.name);
    fields.forEach((field) => {
      const table = field.closest('.edit-table, [data-lines]');
      const line = table && field.closest('tr, [data-line]');
      if (line) {
        if (seen.has(table)) return;
        seen.add(table);
        const rows = [...table.querySelectorAll('tr, [data-line]')].map((row) => fields.filter((other) => row.contains(other)))
          .filter((cells) => cells.length && (cells[0].type === 'checkbox' ? cells[0].checked : cells[0].value.trim()))
          .map((cells) => cells.map((cell) => cell.type === 'checkbox' ? nameOf(form, cell) : plainValue(cell)).filter(Boolean).join(' · '));
        out.push({ name: nameOf(form, table), value: (table.matches('.edit-table') ? shorten(rows) : rows).join('\n') || 'Aucune ligne', group: true });
        return;
      }
      const choice = field.type === 'checkbox' && field.value !== 'on';
      const same = fields.filter((other) => other.name === field.name);
      if (field.type === 'radio' || (!choice && same.length < 2)) {
        const summary = summaryOf(form, field);
        if (summary) out.push(summary);
        return;
      }
      if (seen.has(field.name)) return;
      seen.add(field.name);
      const legend = field.closest('fieldset:not([data-step])')?.querySelector('legend') || step.querySelector('legend');
      const values = choice ? same.filter((other) => other.checked).map((other) => nameOf(form, other)) : same.map(plainValue).filter(Boolean);
      out.push({ name: legend.textContent.trim(), value: values.join(', ') || 'Aucun', group: true });
    });
    return out;
  }

  function wizard(form) {
    const steps = [...form.querySelectorAll(':scope > [data-step]')];
    const actions = form.querySelector(':scope > .form-actions');
    const submits = [...(actions?.querySelectorAll('button[type=submit]') || [])];
    const submit = submits.find((button) => button.classList.contains('primary')) || submits[0];
    if (!steps.length || !submit) return;
    const edit = form.dataset.wizard === 'edit';
    const recap = form.dataset.review !== 'off';
    const before = steps.map((step) => new Map(reviewLines(form, step).filter((line) => line.group).map((line) => [line.name, line.value])));
    const review = make('div', { class: 'review' });
    const last = make('fieldset', { 'data-step': 'Vérifier' }, make('legend', {}, 'Vérifiez avant d\'enregistrer'), review);
    if (recap) {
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
    submits[0].before(previous, next);
    let current = 0;
    let reached = edit ? steps.length - 1 : 0;

    function fillReview() {
      review.replaceChildren();
      steps.slice(0, -1).forEach((step, index) => {
        const change = make('button', { type: 'button', class: 'btn small-btn' }, 'Modifier');
        change.addEventListener('click', () => show(index, true));
        const lines = make('dl');
        const details = reviewLines(form, step);
        details.forEach((line) => {
          const data = make('dd', {}, line.value);
          const changed = line.group ? before[index].has(line.name) && before[index].get(line.name) !== line.value : line.changed;
          if (edit && changed) data.append(make('span', { class: 'pill changed' }, 'modifié'));
          lines.append(make('dt', {}, line.name), data);
        });
        review.append(make('section', {}, make('header', {}, make('h3', {}, step.dataset.step), change),
          details.length ? lines : make('p', { class: 'muted small' }, 'Rien à régler : cette fonction est désactivée.')));
      });
    }

    function show(index, focus) {
      current = index;
      reached = Math.max(reached, index);
      if (recap && index === steps.length - 1) fillReview();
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
    document.querySelectorAll('[data-grow]').forEach(growing);
    document.querySelectorAll('form[data-wizard]').forEach(wizard);
  });
})();
