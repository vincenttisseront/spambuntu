# Développer Spambuntu : architecture et contrats

Ce document décrit ce que les composants partagent. Un nouveau moteur ou une nouvelle page s'ajoute **par des fichiers
à lui**, sans modifier le socle.

## Vue d'ensemble

```
Internet ─► Postfix :25 ─► Rspamd (milter :11332) ─► serveur de messagerie
                              │  modules Lua Spambuntu (manifest.d, « lua ORDRE … »)
                              │  ├─ identité, authentification, pièces jointes, liens…  (filtres : ajoutent des symboles)
                              │  ├─ sandbox (post-filtre 8), IA (post-filtre 9)         (services locaux 127.0.0.1)
                              │  └─ règles (post-filtre 20)                             (décide : livrer, marquer, quarantaine, rejeter)
Console :8443 (utilisateur spambuntu) ── demandes JSON ─► spambuntu-config-apply.service (root) ─► /etc
Portail :8445 (utilisateur spambuntu-portal) ── jetons signés ─► programmes root autorisés par sudoers
```

## Réglages : une section par domaine

`appliance/config/sections/<nom>.py`, découverte automatiquement. Elle définit :

| Élément | Rôle |
| --- | --- |
| `NAME`, `TITLE` | nom (= nom du fichier) et titre affiché dans les erreurs |
| `DEFAULTS` | valeurs par défaut ; `validate({})` doit réussir |
| `validate(raw) -> dict` | normalise et contrôle **tout** (rejoué en root). Lève `ConfigError` avec un message utile. Idempotent |
| `render(cfg, ctx) -> Plan` | fichiers absolus, réglages Postfix (`postconf`), services `master.cf`, transports, redémarrages |
| `ORDER` | facultatif (50) : ordre de rendu ; une section voit dans `ctx.postconf` ce que les précédentes ont décidé |
| `SECRETS` | champs jamais lisibles par la console (rangés à part en 0600). `validate` doit les accepter vides |
| `SECRET_TARGETS` | `{secret: (champs…)}` : où ce secret est envoyé. Si l'un de ces champs change, le secret enregistré n'est pas réutilisé : il faut le ressaisir |
| `MANAGED` | fichiers que la section peut produire : supprimés quand elle ne les produit plus |
| `RECENT` | réglages ajoutés par la version en préparation : écrits seulement s'ils diffèrent de leur valeur d'origine, pour qu'un retour à la version précédente garde ce fichier |
| `RECENT_ITEMS` | de même pour un choix ajouté à une liste existante : `{"liste": ("choix",)}`. À une règle fournie correspond `RECENT_RULES` dans `mail/spambuntu_rules.py` |
| `after_apply(cfg)` | facultatif : message complémentaire (test de connexion…) |

```python
from spambuntu_config import ConfigError, File, Plan, as_bool, as_int, merge_defaults, ucl_string

NAME, TITLE = "exemple", "Exemple"
DEFAULTS = {"enabled": False, "limit": 10}
MANAGED = ("/etc/rspamd/local.d/exemple.conf",)

def validate(raw):
    cfg = merge_defaults(raw, DEFAULTS, TITLE)          # refuse les clés inconnues
    as_bool(cfg["enabled"], "Activation")
    cfg["limit"] = as_int(cfg["limit"], "Limite", 1, 100)
    return cfg

def render(cfg, ctx):                                    # ctx.mail, ctx.domains, ctx.sections["autre"], ctx.postconf, ctx.hostname
    if not cfg["enabled"]:
        return Plan()
    return Plan(files={"/etc/rspamd/local.d/exemple.conf": File(f"limit = {cfg['limit']};\n")})
```

**Passerelle de secours** : une nouvelle section s'ajoute à `SHARED` (recopiée, avec ses champs propres à chaque machine) ou à `LOCAL` (avec la raison) dans
`mail/spambuntu_secours.py` ; un test échoue sinon. Un réglage de filtrage gardé hors des sections doit être ajouté à `shared_config` et à `install`.

Toute valeur écrite dans un fichier passe d'abord par un validateur : pas de saut de ligne, pas de `$` interprété
(`ucl_string` pour Rspamd). La transaction écrit tout, lance `postfix check` et `rspamadm configtest`, puis recharge ;
au moindre refus, tout est restauré.

`mail.json` (domaines, seuils, règles, listes) garde son propre chemin (`spambuntu_mail`), appliqué par la même transaction.

## Moteurs d'analyse

* **Symboles** : déclarés dans `appliance/mail/symbols.d/<moteur>.json` (voir `spambuntu_engines.py`) : catégorie, texte
  français, points par classe (`malware`, `phish`, `impostor`, `bulk`), motif de danger. Préfixe `SPAMBUNTU_`. Le symbole
  est inséré avec un score 0 si seule la classe compte, ou avec des points s'il doit peser dans le score de spam.
* **Un moteur ne décide pas** : il ajoute des symboles ; le moteur de règles décide. Pas de `set_pre_result` ailleurs que
  dans `spambuntu_rules.lua` (exceptions : le module de rétention du sandbox, après les règles, et le refus temporaire, qu'aucune règle
  n'exprime : `spambuntu_auth.lua`, `spambuntu_files.lua`). Un refus temporaire est borné pour un même message, sauf si
  l'administrateur a choisi de différer le courrier tant que le service est arrêté.
* **Échec ouvert** : un moteur absent, lent ou en erreur n'empêche pas la livraison ; il ajoute au plus un symbole `*_ERROR`. Exception, les
  pièces jointes : distinguez ce que le message provoque (il peut le faire exprès : `incomplete_action`), le service débordé (`defer`) et
  le service arrêté (`service_down_action`).
* **Entrées hostiles** : tailles, profondeurs, durées et nombre d'éléments bornés ; rien n'est exécuté sur la passerelle.
* **Durcir un contrôle** : `validate` est rejoué sur la configuration en place à chaque application. Une exigence nouvelle qu'elle pourrait ne
  pas remplir va dans la console, sur ce qui change seulement (exemple : `ruleforms.refuse_costly`, coût des expressions).
* **Lire un message** : `common/spambuntu_message.py` (`parse`), jamais `email.message_from_bytes` seul. Il décode ce que les messageries
  décodent (encodage mal écrit, message joint encodé, S/MIME signé en bloc) et supporte une imbrication sans fin.
* **Attendre** : un post-filtre demande son délai à `budget_lib.lua` (150 s pour tous les moteurs, sur les 200 s d'analyse de Rspamd). Un moteur
  qui dépasserait ferait sauter les règles de filtrage : le message serait alors différé.
* **Transmettre** : un service refuse plus de 64 Ko d'en-tête HTTP. Bornez tout ce qui vient du message (Message-ID, adresses).
* **Expéditeur prouvé** : `sender_auth.lua`. Un DKIM ou un SPF valides ne suffisent pas : ils peuvent être ceux d'un autre domaine.
* **Service local** : `127.0.0.1` uniquement, compte dédié, unité systemd durcie (modèle : `spambuntu-sandboxd.service`). Déclarer qui peut le joindre
  dans son manifeste (`port 11342 _rspamd,spambuntu`) et confiner son compte s'il n'a besoin de rien d'autre (`confine COMPTE`) : tout autre compte est
  refusé par nftables (`admin/spambuntu_local.py`). Un nouveau client d'un port s'y ajoute, sinon il reçoit « connexion refusée ».
  Ports pris : 11332 à 11334 (Rspamd), 11340 (IA), 11341 (sandbox), 11342 (fichiers : YARA, politique), 11343 (liens et
  réécriture), 11344 à 11346 (réputation et contrôles SMTP), 8443 (console), 8444 (worker sandbox → passerelle), 8445 (portail),
  8446 (nœuds Boîtes → passerelle), 8447 (passerelle de secours → principale), 11347 (archivage). Nœud Boîtes : 11350 (service de connexion), 11351 (surveillance des connexions), 20000 et 20001 (SOGo) ; le contrôle des envois
  n'a pas de port (sockets `spambuntu-partage*` de Postfix).
* **Événements** : `common/spambuntu_events.py`, `emit("moteur", "genre", qid=…, verdict=…, threat=…)`, dans
  `/var/log/spambuntu/<moteur>/events.jsonl` (répertoire déclaré dans le manifeste : `install.sh` en tire aussi la rotation, faite avec le compte
  propriétaire). Jamais de contenu ni de secret. La console et le portail masquent les jetons de leurs journaux (`common/spambuntu_weblog.py`) : une
  nouvelle adresse qui porte un jeton s'ajoute à `PATHS`.
* **Lua** : LuaJIT dans Rspamd 3.8.1. Les options d'un symbole identiques entre elles sont **dédoublonnées** par Rspamd :
  ne pas compter sur leur position si deux valeurs peuvent être égales, et les nommer (`folder:spam`, `spam:22`).
* **Ordre des post-filtres** : analyses lentes (8, 9), règles (20), rétention du sandbox (25), copie vers l'archive (28), réécriture (30), signature DKIM et
  ARC (40, toujours la dernière à toucher au message). Un post-filtre placé après les règles demande
  `flags = "nostat,ignore_passthrough"`, sinon Rspamd le saute dès qu'une règle a décidé.
* **Délai** : Rspamd abandonne un message au bout de 8 s par défaut, **sans appliquer les règles**. La section `threats` porte ce délai à 200 s,
  et le budget commun des moteurs (`budget_lib.lua`) s'arrête avant.

## Installation

`appliance/manifest.d/<composant>.conf` déclare comptes, répertoires, commandes, modules Lua, unités (voir
`manifest.d/README.md`) ; `appliance/systemd/`, `appliance/sudoers/<composant>` et `appliance/packages.txt` complètent.
Rien à ajouter dans `install.sh`. Une migration (`hooks/migrations/`) n'est utile que pour transformer des données ; elle ne réécrit
jamais un fichier posé par l'installation. `updater/spambuntu_snapshot.py` garde les fichiers système avant une mise à jour et les
remet lors d'un retour arrière : un nouveau fichier hors de `/opt/spambuntu` et `/etc/spambuntu*` s'ajoute à sa liste `SYSTEM`.
Paquets : dépôts Ubuntu uniquement, 24.04 ou, pour le nœud Boîtes, 26.04 (l'ISO les embarque pour une installation sans internet). Le code
commun aux deux (console, comptes, mises à jour) doit fonctionner avec Python 3.12 et 3.14.

## Console

Une page = `appliance/webui/pages/<nom>.py` avec `register(app, kit)`, un modèle dans `templates/`, une entrée de menu :

```python
from flask import redirect, render_template, request, url_for
from kit import config, form_bool

def register(app, kit):
    kit.nav("Protection", "exemple", "Exemple", "gauge", "exemple_page", order=40)   # rubriques : kit.NAV_GROUPS

    def page(cfg, error=None, status=200):
        return render_template("exemple.html", active="exemple", cfg=cfg, state=kit.state("exemple"), error=error), status

    @app.get("/exemple")
    @kit.require("config.read")                                                       # droits : kit.PERMISSIONS
    def exemple_page():
        return page(kit.load("exemple"))

    @app.post("/exemple")
    @kit.require("config.write")
    def exemple_save():
        raw = {"enabled": form_bool(request.form, "enabled"), "limit": request.form.get("limit", "")}
        try:
            kit.submit("exemple", raw)
        except config.ConfigError as exc:
            return page({**kit.load("exemple"), **raw}, str(exc), 422)                 # la saisie n'est jamais perdue
        return redirect(url_for("exemple_page"))
```

```jinja
{% extends "base.html" %}
{% import "_forms.html" as f with context %}
{% block title %}Exemple · Spambuntu{% endblock %}
{% block content %}
<h1>Exemple</h1>
{{ f.form_error(error) }}{{ f.config_state(state) }}
<form method="post" action="{{ url_for('exemple_save') }}" class="card form">{{ f.csrf() }}
  <h2>Limite</h2>
  {{ f.toggle('enabled', 'Limiter les envois', cfg.enabled, 'Ce que cela change pour les messages.') }}
  {{ f.number('limit', 'Messages par minute', cfg.limit, 1, 100) }}
  {{ f.save() }}
</form>
{% endblock %}
```

* **Tout formulaire où l'on saisit au moins deux informations est un assistant** (`static/wizard.js`) : `<form class="card form"
  data-wizard="create|edit">`, une étape par `{% call f.step('Nom court', 'Titre', 'Explication') %}`, puis `f.save()`. `create` : première
  saisie, étape par étape ; `edit` : réglage existant, on va droit à l'étape voulue. Les noms des champs ne changent pas et la page
  reste utilisable sans JavaScript. Une liste (une ligne par élément dans une zone de texte) se déclare `list='route|person|domain|network'`
  (ou un nouveau genre dans `wizard.js`). Genres : `route`, `person`, `people`, `domain`, `network` (adresse IP ou réseau), `email`,
  `party` (adresse ou domaine), `exempt` et `origin` (adresse, domaine ou réseau), `target` (avec les groupes), `host`, `server`, `resolver`, `nameserver` (adresse IP seule), `suffix` (domaine de recherche), `zone`,
  `entry` (valeur et commentaire), `extension`, `filename`, `hash`, `url`, `word`, `header`, `value`, `redirect`, `language`, `member` (adresse ou groupe de l'annuaire), `folder`, `source` (compte à reprendre) ; au-delà de
  300 lignes, la zone de texte reste, avec sa syntaxe `raw='…'`. Contrôles : `required`, `needed='case'` (obligatoire quand la case est cochée),
  `check='domain|email|host|local|network'`, `above='champ'`, `data-same`, `data-either`, `data-one="message"` (au moins une case). Champs répétés :
  `data-grow="Ajouter…"` sur un tableau ou un bloc de `data-line`. Récapitulatif : `data-review` (`row`, `rows`, `off`),
  `data-review-name` et `data-secret`, décrits en tête de `wizard.js` ; `data-review="off"` sur un formulaire court ou à mots de passe le retire.
  Un formulaire d'ajout se replie : `{% call f.adder('Ajouter…', open=error) %}`. Boutons d'action, recherche, filtres,
  ajout d'un seul champ et connexion restent des formulaires simples. Accord demandé après un premier envoi : `f.confirm_step('Je confirme…')`.
  `tests/test_assistants_regle.py` lit tous les modèles et refuse un formulaire d'au moins deux champs qui n'est pas un assistant ; une exception
  s'y ajoute avec sa raison.
* CSP stricte : aucun script ni style en ligne (`style=`, `onclick=` interdits). Graphiques : SVG générés côté serveur.
  Affichage conditionnel : `data-show-if="champ=valeur"`.
* Classes CSS propres à une page : préfixe de deux lettres (`mn-`, `rg-`, `li-`, `dg-`, `sm-`, `ad-`, `pj-`, `sb-`, `au-`, `nd-`, `nt-`). Une classe sans
  préfixe est partagée par toute la console.
* Couleurs : jetons de `style.css` seulement, thème clair et sombre. Icônes : `_icons.html`.
* Textes : français, voix active, ce que l'utilisateur obtient ; une action garde le même nom de bout en bout ; une erreur
  dit ce qui s'est passé et quoi faire. Champ = libellé visible + aide reliée. Pas de `alert()` ni de `confirm()`.
* Droit réservé (`RESERVED` dans `spambuntu_accounts.py`) : le rôle Administrateur ne l'a pas d'office, il peut le donner. Pour lire le courrier d'autrui.
* Lecture ou action privilégiée : `kit.tool("spambuntu-xxx", [...])`, programme root qui valide ses arguments et répond en JSON,
  autorisé sous-commande par sous-commande dans `sudoers/<composant>`.
* Chaque page est vérifiée par une capture à 1440 px et 390 px, claire et sombre (`tools/bench/shot.py`).

### Une page du nœud Boîtes, des deux côtés

Les pages du blueprint `boites` sont servies par la console du nœud (`/comptes`) et par celle de la passerelle (`/boites/<nœud>/comptes`), avec le même code. Elles
ne touchent à aucun fichier, aucune unité systemd, aucun `current_app.config["BOXES_…"]` : elles demandent le nœud de la requête.

```python
import boites_noeud as noeud
import spambuntu_boxes as boxcfg

def routes(bp, kit):                                                    # appelé par create_blueprint, comme boites_migration.routes
    @bp.get("/exemple")
    @kit.require("config.read")
    def example_page(error=None, typed=None):
        cfg = noeud.current().view()["config"]                          # sans empreinte ; lue une fois par requête
        return render_template("boites_exemple.html", active="example", cfg=cfg, error=error, typed=typed or {}), 422 if error else 200

    @bp.post("/exemple")
    @kit.require("config.write")
    def example_save():
        values = {"hostname": form_text(request.form, "hostname")}
        try:
            noeud.current().edit("settings", values)                    # modification nommée : boxes/spambuntu_boxes_edit.py
        except boxcfg.BoxesError as exc:                                # refus, nœud muet, autre version… : la saisie n'est jamais perdue
            return example_page(noeud.refusal(exc), values)
        kit.flash("success", noeud.current().said("Nom d'hôte enregistré"))     # « : application en cours… » sur le nœud, « . » à distance
        return redirect(url_for("boites.example_page"))
```

* **Adresses** : `url_for("boites.example_page")` suffit partout ; le nœud est ajouté sur la passerelle. Jamais d'adresse écrite à la main (`/comptes`), ni de lien construit
  avec un nom donné par le nœud.
* **Menu** : une ligne `kit.nav` dans `boites.register` (console du nœud) et une entrée dans `boites.GATEWAY_NAV` (passerelle).
* **Une donnée ou une action qui n'est ni la configuration ni une modification nommée** est une commande du contrat ([console unique](noeuds.md)) : l'ajouter dans
  `boxes/spambuntu_boxes_orders.py` (exécution sur le nœud), dans `mail/spambuntu_nodes_orders.py` (droit, champs gardés par root), dans `boites_noeud.ORDERS` (champs gardés par la console, retypés et
  bornés : ce que dit un nœud est hostile) et dans `Local.order`. Un secret n'y passe jamais en clair : un mot de passe est haché avant (`PASSWORD_HASHER`).
* **Gabarits** : `noeud.remote` dit de quel côté on est, `noeud.name` et `noeud.address` viennent de la passerelle. Ne pas appeler `noeud` une variable de la page.
* **Seulement sur le nœud** (fichier déposé, page publique) : dans `local_routes`, ou sous `if not remote:` dans `create_blueprint`. Oublier ce point ferait lire à la passerelle ses propres fichiers.
* **Tests** : `tests/test_webui_boxes.py` pour le nœud, `tests/test_webui_noeuds.py` pour la passerelle (`Machines` joue le contrat et applique les vraies modifications).

Une page écrite avant la console unique (`boites_outlook.py`, branche `feat/outlook`) fonctionne sans changement sur le nœud : `working_config` et `apply_state` restent disponibles dans `boites`. Au moment de la
fusion, appelez ses routes sous `if not remote:`. Pour l'ouvrir aussi sur la passerelle, elle devra : prendre `noeud.current().view()["config"]` au lieu de `working_config()` et `noeud.current().apply_state()` au lieu de
`apply_state()` ; remplacer `mobiles.untrusted_certificates` par `noeud.current().bad_certificates(hostname)` ; faire de ses réglages (lecture, dépôt de la demande, état) une commande `outlook` ; garder le dépôt du connecteur sur
le nœud, un fichier de plusieurs mégaoctets ne tient pas dans un ordre ; dans `boites_compte.html`, n'afficher son bouton que `{% if not noeud.remote %}` d'ici là.

## Portail utilisateur

`appliance/portal/` : application distincte (port 8445, compte `spambuntu-portal`), pages dans `portal_pages/`. Aucune
session : chaque adresse porte un jeton signé (`common/spambuntu_tokens.py`, un « scope » par usage). Le portail ne lit que
`/etc/spambuntu-portal/` : `portal.key`, et les JSON que les sections y écrivent (0640 root:spambuntu-portal).

## Tests

```bash
python3 -m pytest -q tests/test_<sujet>.py              # rapide, sans services
tools/bench/bench.sh up monbanc                         # vraie passerelle isolée (Postfix, Rspamd, console…)
tools/bench/bench.sh exec monbanc python3 /bench/send.py --ip 198.51.100.20 < message.eml
tools/bench/bench.sh exec monbanc python3 /bench/recette.py   # sort de onze messages types
tools/bench/bench.sh sync monbanc                       # après une modification du code
tools/bench/bench.sh down monbanc
```

Le `systemctl` d'un banc est simulé. Avant une version, `tools/bench/vm.sh gateway --boots 2` puis `tools/bench/vm.sh sandbox` démarrent l'appliance
dans une vraie machine virtuelle (noyau et systemd d'Ubuntu, cloud-init, AppArmor, installation comme l'ISO) et y rejouent les recettes. Comptez une
heure sans KVM. Deux passerelles reliées : `tools/bench/secours.sh net`, `serve`, puis `recette`. Autres scénarios d'un banc : `parcours.py` (résumé et portail), `fraude.py` (IBAN et échanges détournés), `rejeu.py` (le rejeu décide-t-il comme Rspamd ?), `archive.py` (archivage), `sensibilisation.py` (exercices d'hameçonnage), `dmarc.py` (assistant DMARC), `verif_pj.py`, `verif_liens.py`, `regles.py`, `scenario_admin.py`,
`cloisonnement.py`.

Deux machines : `tools/bench/scenario_noeuds.sh PASSERELLE BOITES` installe une passerelle et un nœud Boîtes (Ubuntu 26.04, `bench.sh base boxes` une fois), les relie et les appaire.
`tools/bench/scenario_ordres.py PASSERELLE BOITES --durci` y joue ensuite les ordres de la console unique : compte créé puis connecté en IMAP, rejeu, refus, console locale, profil par le port 443, nœud arrêté.

Réseau : `tools/bench/vm_reseau.py gateway|boxes` change l'adresse d'une vraie machine virtuelle par sa console, coupe le courant pendant l'essai et contrôle le retour (après `vm.sh gateway|boxes --modele`).

Mises à jour : `tools/bench/github.py monbanc --branche feat/x` donne au banc un GitHub simulé rempli depuis le dépôt local, puis
`scenario_maj.py suivre installer` change la source et installe par la console. `panne` attend un commit qui empêche la console de démarrer, et
`retour` revient à la version d'avant.

Un moteur a : des tests unitaires (cas nominal, limites, entrées hostiles, service absent) et une vérification sur le banc.
