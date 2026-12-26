// Pages « Règles » : confirmation, filtre de la liste, éditeur (lignes de conditions, champ de valeur adapté, contrôle pendant la saisie).
// Sans ce script tout reste utilisable : chaque valeur a une forme en texte et le serveur valide tout.
(function () {
  "use strict";
  var el = function (tag, attrs, children) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === "text") node.textContent = attrs[k];
      else if (k in node && typeof attrs[k] !== "string") node[k] = attrs[k];
      else node.setAttribute(k, attrs[k]);
    });
    (children || []).forEach(function (c) { if (c) node.appendChild(typeof c === "string" ? document.createTextNode(c) : c); });
    return node;
  };
  var each = function (list, fn) { Array.prototype.forEach.call(list, fn); };

  var tab = document.querySelector(".tabs .active");               // petits écrans : l'onglet ouvert reste visible
  if (tab && tab.parentNode.scrollWidth > tab.parentNode.clientWidth) tab.parentNode.scrollLeft = tab.offsetLeft - 16;

  // ---------------------------------------------------------------- confirmation d'une action
  var dialog = null;
  function confirmThen(text, label, action) {
    if (typeof HTMLDialogElement === "undefined") { action(); return; }
    if (dialog) dialog.remove();
    var yes = el("button", { type: "button", "class": "danger", text: label });
    var no = el("button", { type: "button", text: "Annuler" });
    dialog = el("dialog", { "class": "confirm-dialog", "aria-labelledby": "confirm-text" }, [el("p", { id: "confirm-text", text: text }), el("div", { "class": "actions" }, [yes, no])]);
    document.body.appendChild(dialog);
    yes.addEventListener("click", function () { dialog.close(); action(); });
    no.addEventListener("click", function () { dialog.close(); });
    dialog.showModal();
    no.focus();
  }
  each(document.querySelectorAll("form[data-confirm]"), function (form) {
    form.addEventListener("submit", function (event) {
      if (form.dataset.confirmed) return;
      event.preventDefault();
      event.stopImmediatePropagation();
      var button = event.submitter || form.querySelector("button[type=submit]");
      confirmThen(form.dataset.confirm, form.dataset.confirmLabel || (button && (button.title || button.textContent.trim())) || "Confirmer", function () {
        form.dataset.confirmed = "1";
        if (form.requestSubmit) form.requestSubmit(button && button.form === form ? button : undefined); else form.submit();
      });
    }, true);
  });

  // ---------------------------------------------------------------- filtre de la liste des règles
  var filter = document.querySelector("[data-rule-filter]");
  if (filter) {
    filter.closest("label").hidden = false;
    var plain = function (s) { return s.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/g, ""); };
    var none = document.querySelector("[data-rule-none]");
    filter.addEventListener("input", function () {
      var wanted = plain(filter.value.trim()), shown = 0;
      each(document.querySelectorAll("[data-rule-row]"), function (row) {
        row.hidden = wanted !== "" && plain(row.textContent).indexOf(wanted) < 0;
        if (!row.hidden) shown++;
      });
      if (none) none.hidden = shown > 0;
    });
  }

  // ---------------------------------------------------------------- éditeur
  var form = document.querySelector("form[data-rule-form]");
  if (!form) return;
  var catalog = JSON.parse(form.dataset.catalog);
  var rowsBox = form.querySelector("[data-rows]");
  var template = form.querySelector("[data-row-template]");
  var uid = 0;

  function part(row, name) { return row.querySelector("[data-" + name + "]"); }
  function setValue(row, text) {
    var input = part(row, "value");
    if (input.value !== text) { input.value = text; input.dispatchEvent(new Event("input", { bubbles: true })); }
  }

  // --- champs de valeur : chacun écrit la forme en texte dans l'entrée d'origine, seule envoyée au serveur
  function checkbox(label, checked, onchange) {
    var box = el("input", { type: "checkbox", checked: checked });
    box.addEventListener("change", onchange);
    return { box: box, node: el("label", { "class": "rg-choice" }, [box, el("span", { text: label })]) };
  }

  function choicePicker(row, choices) {
    var input = part(row, "value"), picked = input.value.split(/[,;\s]+/).filter(Boolean), inline = choices.length <= 6;
    var items = [], known = choices.map(function (c) { return c[0]; });
    picked.forEach(function (k) { if (known.indexOf(k) < 0) choices = choices.concat([[k, k, "Autres"]]); });
    var summary = el("summary"), list = el("div", { "class": inline ? "rg-choices" : "choice-list" }), group = null;
    function sync() {
      var on = items.filter(function (i) { return i.box.checked; });
      setValue(row, on.map(function (i) { return i.key; }).join(", "));
      summary.textContent = on.length ? on.map(function (i) { return i.label; }).join(", ") : "Choisir…";
      summary.classList.toggle("none", !on.length);
    }
    choices.forEach(function (c) {
      if (!inline && c[2] && c[2] !== group) { group = c[2]; list.appendChild(el("p", { "class": "choice-group", text: group })); }
      var item = checkbox(c[1], picked.indexOf(c[0]) >= 0, sync);
      item.key = c[0]; item.label = c[1];
      items.push(item);
      list.appendChild(item.node);
    });
    if (inline) { sync(); return list; }
    var panel = el("div", { "class": "choice-panel" });
    if (choices.length > 12) {
      var search = el("input", { type: "search", placeholder: "Rechercher", "aria-label": "Rechercher une valeur" });
      search.addEventListener("input", function (event) {
        event.stopPropagation();
        var wanted = search.value.toLowerCase();
        items.forEach(function (i) { i.node.hidden = (i.label + " " + i.key).toLowerCase().indexOf(wanted) < 0; });
      });
      search.addEventListener("keydown", function (event) { if (event.key === "Enter") event.preventDefault(); });
      panel.appendChild(search);
    }
    panel.appendChild(list);
    var box = el("details", { "class": "choice-box" }, [summary, panel]);
    box.addEventListener("keydown", function (event) { if (event.key === "Escape" && box.open) { box.open = false; summary.focus(); } });
    sync();
    return box;
  }

  function selectFrom(row, items, empty, link) {
    if (!items.length) return el("p", { "class": "muted small widget-empty" }, [empty + " ", el("a", { href: link[1], text: link[0] })]);
    var input = part(row, "value"), select = el("select", { "aria-label": "Valeur" });
    select.appendChild(el("option", { value: "", text: "— choisir —" }));
    items.forEach(function (i) { select.appendChild(el("option", { value: i[0], text: i[1] })); });
    if (input.value && !items.some(function (i) { return i[0] === input.value; })) select.appendChild(el("option", { value: input.value, text: input.value + " (introuvable)" }));
    select.value = input.value;
    select.addEventListener("change", function () { setValue(row, select.value); });
    return select;
  }

  function schedule(row) {
    var input = part(row, "value"), names = catalog.days.map(function (d) { return d[0]; });
    var m = input.value.match(/^(.*?)\s*(?:(\d{1,2}:\d{2})-(\d{1,2}:\d{2}))?\s*$/) || [], on = {};
    (m[1] || (input.value ? "" : "lun-ven")).split(/[,\s]+/).forEach(function (p) {
      var ends = p.split("-"), a = names.indexOf(ends[0]), b = names.indexOf(ends[1] || ends[0]);
      if (p === "tous") names.forEach(function (n) { on[n] = true; });
      else if (a >= 0 && b >= 0) for (var i = a; ; i = (i + 1) % 7) { on[names[i]] = true; if (i === b) break; }
    });
    var start = el("input", { type: "time", value: m[2] || "00:00", "aria-label": "À partir de" }), end = el("input", { type: "time", value: m[3] || "00:00", "aria-label": "Jusqu'à" }), boxes = [];
    function sync() {
      var days = boxes.filter(function (b) { return b.box.checked; }).map(function (b) { return b.key; });
      setValue(row, days.length ? days.join(",") + " " + (start.value || "00:00") + "-" + (end.value || "00:00") : "");
    }
    var days = el("div", { "class": "rg-choices" });
    catalog.days.forEach(function (d) { var b = checkbox(d[0], !!on[d[0]], sync); b.key = d[0]; b.box.setAttribute("aria-label", d[1]); boxes.push(b); days.appendChild(b.node); });
    [start, end].forEach(function (i) { i.addEventListener("change", sync); });
    var out = el("div", { "class": "widget-stack" }, [days, el("div", { "class": "time-range" }, ["de", start, "à", end]),
      el("p", { "class": "hint-text", text: "Même heure des deux côtés : toute la journée. Une plage peut passer minuit." })]);
    sync();
    return out;
  }

  function sensitive(row, choices) {
    var text = part(row, "value").value, at = text.indexOf("motif "), head = at >= 0 ? text.slice(0, at) : text;
    var picked = head.split(";")[0].split(/[,\s]+/), min = (head.match(/min\s+(\d+)/) || [])[1] || "1", boxes = [];
    var count = el("input", { type: "number", min: "1", max: "1000", value: min, "aria-label": "Nombre minimal de valeurs différentes" });
    var pattern = el("input", { type: "text", value: at >= 0 ? text.slice(at + 6) : "", "class": "mono", placeholder: "\\bREF-\\d{4}\\b", maxlength: "200", spellcheck: "false", "aria-label": "Motif personnalisé" });
    var patternRow = el("label", { "class": "pattern" }, ["Motif", pattern]);
    function sync() {
      var types = boxes.filter(function (b) { return b.box.checked; }).map(function (b) { return b.key; }), custom = types.indexOf("custom") >= 0;
      patternRow.hidden = !custom;
      setValue(row, types.length ? types.join(", ") + " ; min " + (count.value || 1) + (custom ? " ; motif " + pattern.value : "") : "");
    }
    var list = el("div", { "class": "rg-choices column" });
    choices.forEach(function (c) { var b = checkbox(c[1], picked.indexOf(c[0]) >= 0, sync); b.key = c[0]; boxes.push(b); list.appendChild(b.node); });
    [count, pattern].forEach(function (i) { i.addEventListener("input", function (event) { event.stopPropagation(); sync(); }); });
    var out = el("div", { "class": "widget-stack" }, [list, patternRow, el("label", { "class": "time-range" }, ["au moins", count, "valeur(s) différente(s)"])]);
    sync();
    return out;
  }

  function buildWidget(row) {
    var key = part(row, "field").value, field = catalog.fields[key], op = part(row, "op").value.replace("!", ""), box = part(row, "widget"), input = part(row, "value");
    var signature = key + "|" + (op === "in_list" || op === "regex" || op === "exists" ? op : "");
    if (row.dataset.widget === signature) return;
    if (row.dataset.widget !== undefined) {                       // changement de champ : garder la valeur si elle a encore un sens
      var before = (row.dataset.widget || "").split("|"), was = catalog.fields[before[0]];
      if (!was || !field || was.type !== field.type || before[1] !== signature.split("|")[1] || field.choices) input.value = "";
    }
    row.dataset.widget = signature;
    each(box.querySelectorAll(":scope > :not([data-value])"), function (n) { n.remove(); });
    input.type = "text"; input.hidden = false; input.className = ""; input.removeAttribute("list"); input.placeholder = ""; input.removeAttribute("min"); input.removeAttribute("max"); input.removeAttribute("step");
    if (!field) { input.hidden = true; return; }
    var widget = null, hint = field.hint;
    if (field.type === "bool" || op === "exists") input.hidden = true;
    else if (op === "in_list") {
      var lists = catalog.lists.filter(function (l) { return (field.lists || []).indexOf(l.kind) >= 0; });
      widget = selectFrom(row, lists.map(function (l) { return [l.id, l.name + " (" + l.count + ")"]; }), "Aucune liste adaptée à ce champ.", ["Créer une liste", "/regles/listes"]);
    } else if (field.type === "group") {
      widget = selectFrom(row, catalog.groups.map(function (g) { return [g.id, g.name + (g.source === "ldap" ? " (annuaire, " : " (") + g.count + ")"]; }), "Aucun groupe.", ["Créer un groupe", "/groupes"]);
    } else if (field.type === "schedule") widget = schedule(row);
    else if (field.type === "sensitive") widget = sensitive(row, field.choices);
    else if (field.choices) widget = choicePicker(row, field.choices);
    else if (field.type === "number") {
      input.type = "number"; input.step = "any"; input.min = field.min; input.max = field.max; input.placeholder = field.min + " – " + field.max;
      if (field.unit) widget = el("span", { "class": "unit", text: field.unit });
    } else {
      input.placeholder = { symbol: "MIME_BAD_EXTENSION", tokens: "exe, js, iso", ip: "203.0.113.0/24" }[field.type] || (op === "regex" ? "facture\\s+n°\\s*\\d+" : "");
      if (field.type === "symbol") input.setAttribute("list", "known-symbols");
      if (op === "regex") { input.className = "mono"; hint = "Sans tenir compte de la casse. Références arrière et répétitions imbriquées refusées. " + hint; }
    }
    var custom = widget && !widget.classList.contains("unit");
    if (custom) input.hidden = true;
    if (widget) box.appendChild(widget);
    box.classList.toggle("with-unit", !!widget && !custom);
    if (hint) box.appendChild(el("p", { "class": "hint-text", text: hint }));
  }

  // --- une ligne : opérateurs du champ choisi, nom d'en-tête, valeur
  function refreshRow(row) {
    var field = catalog.fields[part(row, "field").value], op = part(row, "op"), kind = field ? field.type : "", chosen = op.value;
    op.textContent = "";                                          // seulement les opérateurs du champ choisi
    (field ? catalog.ops[kind] : []).forEach(function (o) {
      if (field.ops.indexOf(o[0]) >= 0) op.appendChild(el("option", { value: o[0], text: o[1] }));
    });
    if (Array.prototype.some.call(op.options, function (o) { return o.value === chosen; })) op.value = chosen;
    op.hidden = !field;
    part(row, "name").hidden = kind !== "header";
    buildWidget(row);
    row.classList.toggle("is-empty", !field);
  }

  function rows() { return Array.prototype.slice.call(rowsBox.querySelectorAll("[data-row]")); }

  function renumber() {
    var all = form.querySelector("[data-match]").value !== "any", list = rows();
    list.forEach(function (row, i) {
      each(row.querySelectorAll("[name^=cond_]"), function (n) { n.name = n.name.replace(/_[^_]*$/, "_" + i); });
      var join = part(row, "join");
      join.options[0].textContent = all ? "et" : "ou";
      join.options[1].textContent = all ? "ou" : "et";
      if (i === 0) join.value = "";
      join.disabled = false;
      join.classList.toggle("first", i === 0);
      row.classList.toggle("is-alt", join.value === "alt");
      row.classList.toggle("opens", !!list[i + 1] && part(list[i + 1], "join").value === "alt" && join.value !== "alt");
      part(row, "remove").disabled = list.length === 1 && !part(row, "field").value;
    });
    buttons[0].textContent = all ? "Ajouter une condition (et)" : "Ajouter une condition (ou)";
    buttons[1].textContent = all ? "Ajouter une alternative (ou)" : "Ajouter une condition liée (et)";
    buttons.forEach(function (b) { b.disabled = list.length >= catalog.max; });
    buttons[1].hidden = !list.length || !part(list[list.length - 1], "field").value;
  }

  function rowProblem(row) {
    var field = catalog.fields[part(row, "field").value], op = part(row, "op").value.replace("!", "");
    if (!field) return rows().some(function (r) { return part(r, "field").value; }) ? "" : "Choisissez au moins une condition";
    if (field.type === "header" && !part(row, "name").value.trim()) return "Indiquez le nom de l'en-tête à examiner";
    if (field.type !== "bool" && op !== "exists" && !part(row, "value").value.trim()) return "Indiquez la valeur attendue pour cette condition";
    return row.dataset.refused || "";
  }

  function setupRow(row) {
    var remove = el("button", { type: "button", "class": "iconbtn row-remove", "data-remove": "", title: "Retirer cette condition", "aria-label": "Retirer cette condition" }, ["✕"]);
    row.insertBefore(remove, part(row, "row-error"));
    remove.addEventListener("click", function () {
      var next = row.nextElementSibling;
      if (next && part(next, "join") && part(row, "join").value === "") part(next, "join").value = "";
      row.remove();
      if (!rows().length) addRow("");
      renumber(); later();
      var target = rows()[0]; if (target) part(target, "field").focus();
    });
    part(row, "field").addEventListener("change", function () { refreshRow(row); renumber(); });
    part(row, "op").addEventListener("change", function () { refreshRow(row); });
    part(row, "join").addEventListener("change", renumber);
    row.addEventListener("focusout", function (event) {
      if (part(row, "field").value && !row.contains(event.relatedTarget) && event.relatedTarget) { row.dataset.left = "1"; later(); }
    });
    row.addEventListener("input", function () { delete row.dataset.refused; });
    row.addEventListener("change", function () { delete row.dataset.refused; });
    part(row, "field").rowRule = function () { return rowProblem(row); };        // lu par wizard.js avant de quitter l'étape
    row.dataset.uid = ++uid;
    refreshRow(row);
  }

  function addRow(join) {
    var row = template.content.firstElementChild.cloneNode(true);
    rowsBox.appendChild(row);
    part(row, "join").value = join;
    setupRow(row);
    return row;
  }

  var buttons = [];
  if (rowsBox) {
    form.classList.add("js");
    ["", "alt"].forEach(function (join) {
      var b = el("button", { type: "button", "class": "small-btn" });
      b.addEventListener("click", function () { var row = addRow(join); renumber(); part(row, "field").focus(); });
      buttons.push(b);
    });
    rowsBox.insertAdjacentElement("afterend", el("div", { "class": "row-buttons" }, buttons));
    rows().forEach(function (row, i) { if (i && !part(row, "field").value) row.remove(); });
    rows().forEach(setupRow);
    form.querySelector("[data-match]").addEventListener("change", renumber);
    renumber();
  }

  // Lignes d'en-têtes repliées : les lignes utilisées plus une, et un bouton pour en ajouter.
  each(form.querySelectorAll("fieldset[data-headers]"), function (group) {
    var lines = Array.prototype.slice.call(group.querySelectorAll(".hdr-row")), shown = 1;
    lines.forEach(function (line, i) { if (Array.prototype.some.call(line.querySelectorAll("input"), function (n) { return n.value; })) shown = i + 1; });
    var button = el("button", { type: "button", "class": "small-btn", text: group.dataset.headers });
    function refresh() { lines.forEach(function (line, i) { line.hidden = i >= shown; }); button.hidden = shown >= lines.length; }
    button.addEventListener("click", function () { shown++; refresh(); lines[shown - 1].querySelector("input").focus(); });
    group.insertAdjacentElement("afterend", button);
    refresh();
  });

  // ---------------------------------------------------------------- résumé en français et contrôle pendant la saisie (fait par le serveur)
  var card = form.querySelector("[data-summary]"), sentence = form.querySelector("[data-sentence]"), general = form.querySelector("[data-summary-error]"), warnings = form.querySelector("[data-warnings]");
  var timer = null, running = null, touched = false;

  function show(answer) {
    card.hidden = false;
    sentence.textContent = answer.sentence || "";
    var list = rowsBox ? rows() : [];
    list.forEach(function (row, i) {
      var error = answer.rows[i] || "", node = part(row, "row-error"), complete = part(row, "value").value !== "" || row.dataset.left;     // pas d'erreur sur une ligne en cours de saisie
      if (error && complete) row.dataset.refused = error; else delete row.dataset.refused;
      node.textContent = complete && touched ? error : "";
      node.hidden = !node.textContent;
      row.classList.toggle("has-error", !node.hidden);
    });
    var pending = Object.keys(answer.rows).length > 0;
    general.textContent = pending ? "Complétez les conditions signalées." : answer.error;
    general.hidden = !general.textContent || !touched;
    if (!answer.sentence) sentence.textContent = touched ? "" : "Le résumé de la règle s'affiche ici.";
    warnings.textContent = "";
    answer.warnings.forEach(function (w) { warnings.appendChild(el("li", { text: w })); });
    warnings.hidden = !answer.warnings.length;
  }

  function verify() {
    if (running) running.abort();
    running = new AbortController();
    fetch(form.dataset.check, { method: "POST", body: new FormData(form), signal: running.signal, credentials: "same-origin" })
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(show)
      .catch(function (error) { if (error.name !== "AbortError") card.hidden = true; });       // hors ligne ou session expirée : l'envoi du formulaire le dira
  }
  function later() { clearTimeout(timer); timer = setTimeout(verify, 400); }
  form.addEventListener("input", function () { touched = true; later(); });
  form.addEventListener("change", function () { touched = true; later(); });
  verify();
})();
