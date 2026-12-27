// Assistants pas à pas. Un formulaire `data-wizard="create|edit"` dont les étapes sont des <fieldset data-step="Nom court">
// (macros `f.step` de _forms.html). Sans JavaScript, les étapes s'affichent à la suite et le formulaire s'envoie tel quel :
// l'assistant n'ajoute et ne renomme aucun champ envoyé au serveur.
//   data-wizard="create" : on avance étape par étape ; "edit" : on va directement à l'étape voulue.
//   <textarea data-list="route|person|domain|network"> : remplacée par des lignes de champs, une case par information.
//   Champs : data-needed="case" : obligatoire quand la case `case` est cochée (« * » : toujours) ; data-check="domain|email|host|local|network" ;
//   data-above="nom" : supérieur au champ `nom` ; data-same="nom" : identique ; data-either="nom" : l'un des deux est rempli.
//   <fieldset data-one="message"> : au moins une case cochée. data-raw : aide sur la syntaxe, masquée dès que les lignes la remplacent.
//   data-grow="Ajouter…" [data-max] sur un tableau, ou sur un bloc de [data-line] : lignes de champs répétées, à ajouter et retirer.
// Récapitulatif : une ligne par champ ; les cases d'un <fieldset> à légende et chaque tableau se lisent ensemble.
//   data-review="row" réunit les champs d'un bloc, "rows" ses [data-line], "off" les écarte (sur le formulaire : pas de récapitulatif) ;
//   data-review-name="Nom" remplace le libellé ; data-secret : jamais réaffiché.
//   <tr data-review-name="Nom"> : nom de la ligne quand il n'est pas dans un champ.
//   <fieldset data-step="Vérifier" data-review-step> : dernière étape propre à la page, complétée par le récapitulatif ; data-open : étape affichée d'abord.
(() => {
  const DOMAIN = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/i;
  const domain = (value) => DOMAIN.test(value) ? '' : 'Nom de domaine attendu, par exemple exemple.fr';
  const NETWORK = /^((\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?|[0-9a-f:]*:[0-9a-f:.]*(\/\d{1,3})?)$/i;
  const network = (value) => NETWORK.test(value) ? '' : 'Adresse IP ou réseau attendu, par exemple 203.0.113.10 ou 203.0.113.0/24';
  const EMAIL = /^[^\s@<>;,]+@[^\s@<>;,]+\.[^\s@<>;,]{2,}$/;
  const email = (value) => EMAIL.test(value) ? '' : 'Adresse de messagerie attendue, par exemple marie@exemple.fr';
  const host = (value) => /[\s/]|:\/\//.test(value) ? 'Nom ou adresse IP du serveur, sans espace ni « https:// »' : '';
  const party = (value) => value.includes('@') ? email(value) : domain(value) && 'Adresse (marie@exemple.fr) ou domaine (exemple.fr) attendu';
  const source = (value) => network(value) && party(value) && 'Adresse IP, réseau, adresse de messagerie ou domaine attendu';
  const target = (value) => {                              // adresse, domaine ou « groupe:identifiant » choisi dans les suggestions
    if (/^groupe:\S+$/i.test(value)) return '';
    return party(value) && 'Adresse, domaine ou groupe attendu, par exemple marie@exemple.fr ou exemple.fr';
  };
  const local = (value) => /[@\s]/.test(value) ? 'Partie avant le « @ » seulement, sans espace' : '';
  const CHECKS = { domain, email, host, local, network };
  const single = (add, label, placeholder, check, more = {}) => ({ add, columns: [{ key: 'value', label, placeholder, check, unique: true, ...more }],
    parse: (line) => ({ value: line }), format: (v) => v.value });
  const PORT = { key: 'port', label: 'Port', placeholder: '25', type: 'number', min: 1, max: 65535 };
  const hostPort = (text) => {                             // « serveur », « serveur:port » ou « [IPv6]:port »
    const found = text.match(/^(\[[^\]]*\]|[^:]*)(?::(\d+))?$/);
    return { host: found ? found[1] : text, port: found ? found[2] || '' : '' };
  };
  const joinPort = (v) => `${v.host}${v.port ? `:${v.port}` : ''}`;
  const MAX_ROWS = 300;                                    // au-delà, la zone de texte reste plus pratique (et plus légère)
  // Un genre : colonnes, lecture et écriture d'une ligne, `show` pour le récapitulatif, `split` et `tab` pour un collage de tableur.
  const LISTS = {
    route: {
      add: 'Ajouter un domaine',
      columns: [
        { key: 'domain', label: 'Domaine', placeholder: 'exemple.fr', required: true, unique: true, check: domain },
        { key: 'host', label: 'Serveur qui reçoit le courrier', placeholder: 'mail.exemple.fr', required: true,
          check: host },
        PORT,
      ],
      parse: (line) => {
        const [name, relay = ''] = line.split(/\s+/);
        return { domain: name, ...hostPort(relay) };
      },
      format: (v) => `${v.domain} ${joinPort(v)}`,
      show: (line) => line.replace(/\s+/, ' → '),
    },
    person: {
      add: 'Ajouter une personne',
      columns: [
        { key: 'name', label: 'Prénom et nom', placeholder: 'Jean Dupont', required: true },
        { key: 'address', label: 'Adresse', placeholder: 'jean.dupont@exemple.fr', type: 'email', required: true, check: email },
      ],
      parse: (line) => {
        const cut = line.lastIndexOf(';');
        return cut < 0 ? { name: line, address: '' } : { name: line.slice(0, cut).trim(), address: line.slice(cut + 1).trim() };
      },
      format: (v) => `${v.name} ; ${v.address}`,
      tab: ' ; ',
    },
    domain: single('Ajouter un domaine', 'Domaine', 'exemple.fr', domain),
    network: single('Ajouter une adresse ou un réseau', 'Adresse IP ou réseau', '203.0.113.0/24', network),
    nameserver: single('Ajouter un serveur', 'Adresse IP du serveur', '192.0.2.53', (v) => v.includes('/') || network(v) ? 'Adresse IP attendue, par exemple 192.0.2.53' : ''),
    suffix: single('Ajouter un domaine', 'Domaine', 'exemple.fr', (v) => /^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/i.test(v) ? '' : 'Nom de domaine attendu, par exemple exemple.fr'),
    email: single('Ajouter une adresse', 'Adresse', 'admin@exemple.fr', email, { type: 'email' }),
    party: { ...single('Ajouter une ligne', 'Adresse ou domaine', 'partenaire.fr', party), split: /[\n\r,;\t]+/,
      parse: (line) => ({ value: line.match(/<\s*([^<>\s]+@[^<>\s]+)\s*>/)?.[1] || line.replace(/^["' @]+|["' ]+$/g, '') }), format: (v) => v.value.replace(/^@/, '') },
    exempt: single('Ajouter une exemption', 'Adresse IP, réseau, adresse ou domaine', 'partenaire.fr', source),
    origin: single('Ajouter une ligne', 'Adresse, domaine ou réseau IP', 'pourriel.example', (v) => source(v.replace(/^@/, ''))),
    target: single('Ajouter une exclusion', 'Adresse, domaine ou groupe', 'robot@exemple.fr', target),
    host: single('Ajouter un nom', 'Nom d\'hôte', 'mx.exemple.fr', host),
    server: { add: 'Ajouter un serveur', columns: [{ key: 'host', label: 'Serveur', placeholder: 'mail2.exemple.fr', required: true, check: host }, PORT],
      parse: hostPort, format: joinPort, tab: ':' },
    resolver: { add: 'Ajouter un serveur', parse: hostPort, format: joinPort, tab: ':',
      columns: [{ key: 'host', label: 'Adresse du serveur', placeholder: '10.0.0.53', required: true,
        check: (v) => /^(\d{1,3}\.){3}\d{1,3}$/.test(v) ? '' : 'Adresse IPv4 attendue, par exemple 10.0.0.53' }, { ...PORT, placeholder: '53' }] },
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
      tab: ' # ',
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
    url: single('Ajouter une adresse', 'Adresse', 'https://', (v) => /^https?:\/\/\S+$/i.test(v) ? '' : 'Adresse complète attendue, commençant par https://'),
    word: single('Ajouter une ligne', 'Mot ou expression', 'bulletin de paie'),
    header: single('Ajouter un en-tête à retirer', 'En-tête', 'X-Originating-IP', (v) => /^[\w-]+$/.test(v) ? '' : 'Nom d\'en-tête seul, sans espace ni « : »'),
    value: single('Ajouter une valeur', 'Valeur', ''),
    redirect: {
      add: 'Ajouter une boîte partagée',
      columns: [
        { key: 'from', label: 'Liste ou boîte partagée', placeholder: 'contact@exemple.fr', type: 'email', required: true, unique: true, check: email },
        { key: 'to', label: 'Responsable qui reçoit le résumé', placeholder: 'marie@exemple.fr', type: 'email', required: true, check: email },
      ],
      parse: (line) => { const [from, to = ''] = line.split('->'); return { from: from.trim(), to: to.trim() }; },
      format: (v) => `${v.from} -> ${v.to}`,
      tab: ' -> ',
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
      tab: ' = ',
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
      tab: ' ; ',
      show: (line) => line.split(';').map((part) => part.trim()).filter(Boolean).join(' · '),
    },
    member: {                                              // « groupe:adresse » : groupe de l'annuaire
      add: 'Ajouter une adresse',
      columns: [
        { key: 'address', label: 'Adresse', placeholder: 'prenom.nom@exemple.fr', type: 'email', required: true, unique: true, check: email },
        { key: 'kind', label: 'Nature', options: [['', 'Personne, boîte ou liste'], ['groupe', 'Groupe de l\'annuaire']] },
      ],
      parse: (line) => /^groupe:/i.test(line) ? { address: line.slice(7).trim(), kind: 'groupe' } : { address: line, kind: '' },
      format: (v) => `${v.kind ? 'groupe:' : ''}${v.address}`,
      show: (line) => line.replace(/^groupe:(.*)$/, '$1 (groupe de l\'annuaire)'),
    },
    folder: single('Ajouter un dossier', 'Dossier', 'Archives/2009', (v) => /[,#]/.test(v) ? 'Un nom qui contient « , » ou « # » ne peut pas être ignoré ici' : ''),
    source: {                                              // compte à reprendre ; le mot de passe peut contenir des « ; » et n'est jamais relu
      add: 'Ajouter un compte',
      columns: [
        { key: 'user', label: 'Identifiant sur l\'ancien serveur', placeholder: 'jean@exemple.fr', required: true, unique: true,
          check: (v) => v.includes(';') ? 'Un identifiant ne peut pas contenir « ; »' : '' },
        { key: 'address', label: 'Adresse sur ce nœud', placeholder: 'Vide : la même', type: 'email', check: email },
        { key: 'password', label: 'Mot de passe', type: 'password', showIf: 'mode=password' },
      ],
      parse: (line) => { const [user, address = '', ...rest] = line.split(';'); return { user: user.trim(), address: address.trim(), password: rest.join(';').trim() }; },
      format: (v) => v.password ? `${v.user} ; ${v.address} ; ${v.password}` : [v.user, v.address].filter(Boolean).join(' ; '),
      tab: ' ; ',
      show: (line) => { const [user, address = '', ...rest] = line.split(';').map((part) => part.trim()); return `${user}${address && address !== user ? ` → ${address}` : ''}${rest.length ? ' (mot de passe saisi)' : ''}`; },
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
    const shownIf = (column) => column.showIf ? { 'data-show-if': column.showIf } : {};     // colonne selon un autre champ (static/form.js)
    kind.columns.forEach((column) => head.append(make('span', shownIf(column), column.label)));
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
          : make('input', { type: column.type || 'text', 'data-key': column.key, placeholder: (kind.columns.length === 1 && area.placeholder.split('\n')[0]) || column.placeholder || '', autocomplete: column.type === 'password' ? 'new-password' : 'off', spellcheck: 'false' });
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
        row.append(make('label', { class: 'cell', ...shownIf(column) }, make('span', {}, column.label), input));   // libellé visible sur petit écran
      });
      const remove = make('button', { type: 'button', class: 'iconbtn', 'aria-label': 'Retirer la ligne', title: 'Retirer' }, '✕');
      remove.addEventListener('click', () => {
        row.remove();
        if (!body.children.length) addRow();
        sync();
        area.dispatchEvent(new Event('change', { bubbles: true }));
      });
      row.append(remove);
      body.append(row);
      if (kind.columns.some((column) => column.showIf)) document.dispatchEvent(new Event('change'));
      return row;
    };
    given.forEach((line) => addRow(kind.parse(line)));
    if (!body.children.length) addRow();
    body.addEventListener('input', (event) => { event.target.setCustomValidity(''); sync(); });
    add.addEventListener('click', () => addRow().querySelector('input').focus());
    // Coller plusieurs lignes (tableur, messagerie) : une ligne de champs par élément.
    body.addEventListener('paste', (event) => {
      const parts = (event.clipboardData?.getData('text') || '').split(kind.split || /[\n\r]+/)
        .map((part) => part.trim().replace(/\t+/g, kind.tab || ' ')).filter((part) => part && !part.startsWith('#'));
      if (parts.length < 2) return;
      event.preventDefault();
      sync();
      if (body.children.length + parts.length > MAX_ROWS) {   // trop pour des lignes de champs : retour à la zone de texte, sans rien perdre
        area.value = [area.value, ...parts.map((part) => kind.format(kind.parse(part)))].filter(Boolean).join('\n');
        box.remove();
        area.hidden = false;
        hints.forEach((hint) => { hint.hidden = false; });
        area.closest('.field')?.classList.remove('has-rows');
        area.focus();
      } else {
        const row = event.target.closest('.rows-row');
        parts.forEach((part) => addRow(kind.parse(part)));
        if (![...row.querySelectorAll('input')].some((input) => input.value.trim())) row.remove();
        sync();
      }
      area.dispatchEvent(new Event('change', { bubbles: true }));
    });
    const hints = [...(area.closest('.field')?.querySelectorAll('[data-raw]') || [])];
    hints.forEach((hint) => { hint.hidden = true; });       // la syntaxe ne sert plus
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
    const model = (lines().find((line) => !key(line).value.trim()) || lines().pop())?.cloneNode(true);
    if (!model) return;
    if (key(model).value.trim()) model.querySelectorAll('input').forEach((input) => { input.value = ''; });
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
    const filled = lines().filter((line) => key(line).value.trim());        // une ligne vide seulement si rien n'est saisi
    lines().forEach((line, index) => { if (filled.includes(line) || (!filled.length && !index)) equip(line); else line.remove(); });
    body.addEventListener('input', (event) => event.target.setCustomValidity(''));
    add.addEventListener('click', () => { key(append()).focus(); refresh(); });
    box.tHead?.rows[0].append(make('th'));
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
      const either = field.dataset.either && form.elements[field.dataset.either];
      if (either && !field.value.trim() && !either.value) message = `À remplir, ou bien : ${nameOf(form, either).toLowerCase()}`;
      const choices = field.type === 'checkbox' && field.closest('[data-one]');
      if (choices && field === choices.querySelector('input[type=checkbox]:enabled') && !choices.querySelector('input:checked')) message = choices.dataset.one;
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
  const titleOf = (node) => node.dataset.reviewName || textOf(document.getElementById(node.getAttribute('aria-labelledby')))
    || node.getAttribute('aria-label') || textOf(node.querySelector(':scope > legend'));

  function nameOf(form, field) {
    if (field.dataset.reviewName) return field.dataset.reviewName;
    const label = (field.id && form.querySelector(`label[for="${CSS.escape(field.id)}"]`)) || field.closest('label');
    return textOf(label?.querySelector('strong') || label) || titleOf(field) || field.name;
  }

  function isChanged(field) {
    if (field.type === 'checkbox' || field.type === 'radio') return field.checked !== field.defaultChecked;
    if (field.type === 'file') return field.files.length > 0;
    if (field.tagName === 'SELECT') {
      const options = [...field.options];
      return options.some((option) => option.selected !== option.defaultSelected) && options.some((option) => option.defaultSelected);
    }
    return field.type === 'number' ? Number(field.value) !== Number(field.defaultValue) : field.value !== field.defaultValue;
  }

  const shorten = (lines) => lines.length > 12 ? [...lines.slice(0, 10), `… et ${lines.length - 10} autres`] : lines;

  function valueOf(field) {
    if (field.type === 'checkbox') return field.checked ? 'Oui' : 'Non';
    if (field.type === 'file') return [...field.files].map((file) => file.name).join('\n') || 'Aucun fichier';
    if (field.type === 'password' || 'secret' in field.dataset) return field.value ? 'Nouvelle valeur' : field.placeholder.includes('enregistré') ? 'Inchangé' : '';
    if (field.tagName === 'SELECT') return [...field.selectedOptions].map((option) => option.textContent.trim()).join(', ');
    let value = field.value.trim();
    if (field.dataset.list) return shorten(value.split('\n').filter(Boolean).map(LISTS[field.dataset.list]?.show || ((line) => line))).join('\n');
    if (value.startsWith('-----BEGIN')) {
      const count = value.split('-----BEGIN').length - 1;
      return `${count} élément${count > 1 ? 's' : ''} au format PEM`;
    }
    if (value.length > 600) value = `${value.slice(0, 600)}…`;
    const cell = value && field.type === 'number' && field.closest('td[data-label]');
    if (cell) return `${cell.dataset.label.toLowerCase()} : ${value}`;
    const unit = value && field.type === 'number' && field.parentElement.querySelector(':scope > .unit');
    if (!unit) return value;
    return unit.compareDocumentPosition(field) & Node.DOCUMENT_POSITION_FOLLOWING ? `${textOf(unit)} ${value}` : `${value} ${textOf(unit)}`;
  }

  // Une rangée de champs en une ligne ; '' si elle est vide ou si sa case n'est pas cochée.
  function rowText(form, fields) {
    const [first] = fields;
    if (first.type === 'checkbox' ? !first.checked : !first.value.trim()) return '';
    return fields.map((field) => field.type !== 'checkbox' ? valueOf(field) : field.checked ? nameOf(form, field) : '').filter(Boolean).join(' · ');
  }

  // Ce qui se lit ensemble : un bloc data-review, un tableau, les cases d'une même question ; sinon le champ seul.
  function blockOf(step, field) {
    const box = field.closest('[data-review=row], [data-review=rows], table');
    if (box && step.contains(box)) return box;
    if (!['checkbox', 'radio'].includes(field.type)) return field;
    const question = field.closest('fieldset');
    if (question !== step && question.querySelector(':scope > legend')) return question;
    return field.type === 'radio' || field.value !== 'on' ? step : field;                      // la question est alors le titre de l'étape
  }

  // Les lignes du récapitulatif d'une étape : { name, value, changed, group }.
  function linesOf(form, step) {
    const groups = new Map();
    fieldsOf(step).filter((field) => field.name && !field.closest('[data-review=off]')).forEach((field) => {
      const block = blockOf(step, field);
      groups.set(block, [...(groups.get(block) || []), field]);
    });
    const lines = [...groups].map(([block, fields]) => {
      const line = { name: titleOf(block), changed: fields.some(isChanged), group: true };
      if (block.tagName === 'TABLE' || block.dataset.review === 'rows') {
        const rows = new Map();
        fields.forEach((field) => {
          const row = field.closest('tr, [data-line]') || block;
          rows.set(row, [...(rows.get(row) || []), field]);
        });
        const texts = [...rows].map(([row, cells]) => {
          const text = rowText(form, cells);
          return text && row !== block && row.dataset.reviewName ? `${row.dataset.reviewName} : ${text}` : text;
        }).filter(Boolean);
        return { ...line, value: (block.tagName === 'TABLE' ? shorten(texts) : texts).join('\n') || 'Aucune ligne' };
      }
      if (block.dataset.review === 'row') return { ...line, value: fields.map(valueOf).filter(Boolean).join(' · ') };
      if (block.tagName === 'FIELDSET' && !(fields.length === 1 && fields[0].type === 'checkbox')) {
        const chosen = fields.filter((field) => field.checked).map((field) => nameOf(form, field));
        const left = fields.filter((field) => !field.checked).map((field) => nameOf(form, field));
        const short = chosen.length <= 2 || chosen.join(', ').length <= 260 ? chosen.join(', ') || 'Aucun choix'
          : `${chosen.length} sur ${fields.length}${left.length && left.length <= 3 ? `, sauf : ${left.join(', ')}` : ''}`;
        return { ...line, value: short };
      }
      const [field] = fields;
      const fallback = field.type === 'number' && field.placeholder ? `Par défaut (${field.placeholder})` : 'Aucune valeur';
      return { name: nameOf(form, field), value: valueOf(field) || fallback, changed: line.changed, fold: field.closest('details') };
    });
    lines.forEach((line) => {                                // même libellé dans plusieurs volets : préciser lequel
      const twin = line.fold && form.contains(line.fold) && lines.some((other) => other !== line && other.name === line.name);
      if (twin) line.label = `${line.name} (${textOf(line.fold.querySelector('summary')).toLowerCase()})`;
    });
    return lines;
  }

  // ------------------------------------------------------------------ étapes
  function wizard(form) {
    const steps = [...form.querySelectorAll(':scope > [data-step]')];
    const actions = form.querySelector(':scope > .form-actions');
    const submits = [...(actions?.querySelectorAll('button[type=submit]') || [])];
    const submit = submits.find((button) => button.classList.contains('primary')) || submits[0];
    if (!steps.length || !submit) return;
    const edit = form.dataset.wizard === 'edit';
    const recap = form.dataset.review !== 'off';
    const before = steps.map((step) => new Map(linesOf(form, step).filter((line) => line.group).map((line) => [line.name, line.value])));
    const review = make('div', { class: 'review' });
    const own = steps.find((step) => 'reviewStep' in step.dataset);
    if (own) own.append(review);
    else if (recap) {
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
    submits[0].before(previous, next);
    let current = 0;
    let reached = edit ? steps.length - 1 : 0;

    function fillReview() {
      review.replaceChildren();
      steps.slice(0, -1).forEach((step, index) => {
        const change = make('button', { type: 'button', class: 'btn small-btn' }, 'Modifier');
        change.addEventListener('click', () => show(index, true));
        const lines = make('dl');
        const details = linesOf(form, step);
        details.forEach((line) => {
          const data = make('dd', {}, line.value || 'Aucune valeur');
          const known = line.group && before[index].has(line.name);          // une ligne retirée d'un tableau compte aussi
          if (edit && (known ? before[index].get(line.name) !== line.value : line.changed)) data.append(make('span', { class: 'pill changed' }, 'modifié'));
          lines.append(make('dt', {}, line.label || line.name), data);
        });
        const inactive = [...step.querySelectorAll('[name]:not([type=hidden])')].some((field) => !field.closest('[data-review=off]'));
        if (!details.length && !inactive) return;
        review.append(make('section', {}, make('header', {}, make('h3', {}, step.dataset.step), change),
          details.length ? lines : make('p', { class: 'muted small' }, 'Rien à régler avec les choix faits aux autres étapes.')));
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
      event.target.closest('[data-one]')?.querySelector('input[type=checkbox]:enabled')?.setCustomValidity('');
    });
    form.noValidate = true;                                  // les bulles d'une étape masquée ne s'afficheraient pas
    form.addEventListener('submit', (event) => {
      const index = steps.findIndex((step) => firstInvalid(form, step));
      if (index < 0) return;
      event.preventDefault();
      refuse(index, firstInvalid(form, steps[index]));
    }, true);
    form.classList.add('wizard-on');
    show(Math.max(0, steps.findIndex((step) => 'open' in step.dataset)));
  }

  document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('textarea[data-list]').forEach(listEditor);
    document.querySelectorAll('[data-grow]').forEach(growing);
    document.querySelectorAll('form[data-wizard]').forEach(wizard);
  });
})();
