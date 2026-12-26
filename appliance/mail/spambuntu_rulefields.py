"""Catalogue des conditions du moteur de règles : ce qu'on peut tester, comment on le saisit, comment on le lit en français.

Une condition stockée est {"field", "op", "value"[, "not": true][, "name": "En-tête"]}. Chaque champ a un type, qui
fixe ses opérateurs, le contrôle de sa valeur, sa forme en texte (formulaire sans script, export) et sa traduction
en primitives simples pour le moteur (`compile`), partagées par les moteurs Python et Lua.
"""
from __future__ import annotations

import ipaddress
import re
import unicodedata
import warnings

import spambuntu_engines as engines

MAX_TEXT = 120
MAX_REGEX = 200
MAX_TOKENS = 60


class RulesError(Exception):
    """Règle ou liste invalide (message destiné à l'administrateur)."""


# --------------------------------------------------------------------------- choix proposés

SPF = (("pass", "réussi", ("R_SPF_ALLOW",)), ("fail", "échec (-all)", ("R_SPF_FAIL",)), ("softfail", "échec souple (~all)", ("R_SPF_SOFTFAIL",)),
       ("neutral", "neutre (?all)", ("R_SPF_NEUTRAL",)), ("none", "aucune politique", ("R_SPF_NA",)),
       ("error", "erreur DNS ou politique illisible", ("R_SPF_DNSFAIL", "R_SPF_PERMFAIL")))
DKIM = (("pass", "signature valide", ("R_DKIM_ALLOW",)), ("fail", "signature invalide", ("R_DKIM_REJECT",)), ("none", "aucune signature", ("R_DKIM_NA",)),
        ("error", "clé absente ou illisible", ("R_DKIM_TEMPFAIL", "R_DKIM_PERMFAIL")))
DMARC = (("pass", "conforme", ("DMARC_POLICY_ALLOW", "DMARC_POLICY_ALLOW_WITH_FAILURES")), ("reject", "échec, politique « reject »", ("DMARC_POLICY_REJECT",)),
         ("quarantine", "échec, politique « quarantine »", ("DMARC_POLICY_QUARANTINE",)), ("monitor", "échec, politique « none »", ("DMARC_POLICY_SOFTFAIL",)),
         ("none", "aucune politique publiée", ("DMARC_NA",)), ("error", "erreur DNS ou politique illisible", ("DMARC_DNSFAIL", "DMARC_BAD_POLICY")))
ARC = (("pass", "chaîne valide", ("ARC_ALLOW",)), ("fail", "chaîne invalide", ("ARC_REJECT", "ARC_INVALID")), ("none", "aucune chaîne", ("ARC_NA",)),
       ("error", "erreur DNS", ("ARC_DNSFAIL",)))
POLICY_ACTIONS = (("reject", "rejeter"), ("quarantine", "mettre en quarantaine"), ("tag", "marquer"))
POLICY_ENGINES = (("auth", "Authentification"), ("att", "Pièces jointes"), ("url", "Liens"), ("rep", "Réputation"))
POLICY = tuple((f"{a}_{e}", f"{el} : {al}", (f"SPAMBUNTU_POLICY_{a.upper()}_{e.upper()}",)) for a, al in POLICY_ACTIONS for e, el in POLICY_ENGINES)
POLICY += (("quarantine_fraud", "IBAN et échanges détournés : mettre en quarantaine", ("SPAMBUNTU_POLICY_QUARANTINE_FRAUD",)),)

# Verdicts regroupés : (clé, libellé, rubrique, symboles exacts, textes contenus dans le nom du symbole).
_VERDICTS = (
    ("any_malware", "Programme malveillant, quel que soit le moteur", "Tous les moteurs", ("SPAMBUNTU_SANDBOX_MALICIOUS",), ("VIRUS", "TROJAN", "RANSOM")),
    ("any_phish", "Hameçonnage, quel que soit le moteur", "Tous les moteurs", 
     ("SPAMBUNTU_AI_PHISHING", "SPAMBUNTU_AI_CREDENTIALS", "SPAMBUNTU_SANDBOX_URL_MALICIOUS", "SPAMBUNTU_SANDBOX_PHISHING"), ("PHISHED_",)),
    ("antivirus", "Virus reconnu par l'antivirus", "Pièces jointes", (), ("VIRUS",)),
    ("ai_phishing", "Hameçonnage", "IA", ("SPAMBUNTU_AI_PHISHING",), ()),
    ("ai_credentials", "Demande d'identifiants", "IA", ("SPAMBUNTU_AI_CREDENTIALS",), ()),
    ("ai_bec", "Fraude au président ou à la facture", "IA", ("SPAMBUNTU_AI_BEC",), ()),
    ("ai_impersonation", "Usurpation d'identité", "IA", ("SPAMBUNTU_AI_IMPERSONATION",), ()),
    ("ai_payment", "Demande de paiement", "IA", ("SPAMBUNTU_AI_PAYMENT",), ()),
    ("ai_invoice_change", "Changement de coordonnées bancaires", "IA", ("SPAMBUNTU_AI_INVOICE_CHANGE",), ()),
    ("ai_gift_cards", "Demande de cartes cadeaux", "IA", ("SPAMBUNTU_AI_GIFT_CARDS",), ()),
    ("ai_malware_lure", "Leurre de logiciel malveillant", "IA", ("SPAMBUNTU_AI_MALWARE_LURE",), ()),
    ("ai_scam", "Escroquerie", "IA", ("SPAMBUNTU_AI_SCAM",), ()),
    ("ai_spam", "Courrier indésirable", "IA", ("SPAMBUNTU_AI_SPAM",), ()),
    ("ai_prompt_injection", "Tentative de manipulation de l'IA", "IA", ("SPAMBUNTU_AI_PROMPT_INJECTION",), ()),
    ("vip_spoof", "Nom d'un dirigeant usurpé", "Identité", ("SPAMBUNTU_VIP_SPOOF",), ()),
    ("lookalike", "Domaine imitateur", "Identité", ("SPAMBUNTU_LOOKALIKE", "SPAMBUNTU_IDN_HOMOGLYPH"), ()),
    ("brand", "Nom d'une marque dans un autre domaine", "Identité", ("SPAMBUNTU_BRAND_IN_DOMAIN",), ()),
    ("bad_extension", "Extension dangereuse ou double extension", "Pièces jointes", ("MIME_BAD_EXTENSION", "MIME_DOUBLE_BAD_EXTENSION"), ()),
    ("encrypted_archive", "Archive protégée par mot de passe", "Pièces jointes", ("MIME_ENCRYPTED_ARCHIVE",), ()),
    ("fresh_url", "Lien vers un domaine créé récemment", "Liens", ("SEM_URIBL_FRESH15",), ()),
    ("blocked_url", "Lien présent dans une liste noire", "Liens", (), ("URIBL_", "SURBL_", "DBL_")),
)
_VERDICT_MAP = {v[0]: v for v in _VERDICTS}


def verdict_choices() -> list:
    """[(clé, libellé, rubrique)] : verdicts regroupés, puis un choix par symbole déclaré par les moteurs installés (symbols.d)."""
    known = {name for v in _VERDICTS[2:] for name in v[3]}
    out = [(k, label, group) for k, label, group, _, _ in _VERDICTS]
    for name, spec in sorted(engines.declared().items(), key=lambda kv: (kv[1]["category"], kv[1]["text"])):
        if name not in known and not name.startswith(("SPAMBUNTU_POLICY_", "SPAMBUNTU_USER_", "SPAMBUNTU_RULE", "SPAMBUNTU_FIRST_CONTACT", "SPAMBUNTU_SENDER_FIRST_CONTACT")):
            out.append((name, spec["text"], spec["category"]))
    order = list(dict.fromkeys(["Tous les moteurs", "Pièces jointes", "Sandbox", "Liens", "IA", "Identité"] + [g for _, _, g in out]))
    return sorted(out, key=lambda c: order.index(c[2]))


def verdict_symbols(keys) -> tuple:
    """(symboles exacts, textes contenus) d'une liste de verdicts."""
    exact, contains = [], []
    for key in keys:
        if key in _VERDICT_MAP:
            exact += _VERDICT_MAP[key][3]
            contains += _VERDICT_MAP[key][4]
            cls = {"any_malware": "malware", "any_phish": "phish"}.get(key)
            if cls:
                exact += [n for n, spec in engines.declared().items() if spec["signals"].get(cls, 0) >= 80 and "_AI_" not in n]
        else:
            exact.append(key)
    return tuple(dict.fromkeys(exact)), tuple(dict.fromkeys(contains))


_COUNTRIES = """AD Andorre;AE Émirats arabes unis;AF Afghanistan;AG Antigua-et-Barbuda;AI Anguilla;AL Albanie;AM Arménie;AO Angola;AQ Antarctique;AR Argentine;AS Samoa américaines;AT Autriche;AU Australie;AW Aruba;AX Îles Åland;AZ Azerbaïdjan
BA Bosnie-Herzégovine;BB Barbade;BD Bangladesh;BE Belgique;BF Burkina Faso;BG Bulgarie;BH Bahreïn;BI Burundi;BJ Bénin;BL Saint-Barthélemy;BM Bermudes;BN Brunei;BO Bolivie;BQ Pays-Bas caribéens;BR Brésil;BS Bahamas;BT Bhoutan;BW Botswana;BY Biélorussie;BZ Belize
CA Canada;CC Îles Cocos;CD Congo (RDC);CF République centrafricaine;CG Congo;CH Suisse;CI Côte d'Ivoire;CK Îles Cook;CL Chili;CM Cameroun;CN Chine;CO Colombie;CR Costa Rica;CU Cuba;CV Cap-Vert;CW Curaçao;CX Île Christmas;CY Chypre;CZ Tchéquie
DE Allemagne;DJ Djibouti;DK Danemark;DM Dominique;DO République dominicaine;DZ Algérie;EC Équateur;EE Estonie;EG Égypte;EH Sahara occidental;ER Érythrée;ES Espagne;ET Éthiopie;FI Finlande;FJ Fidji;FK Îles Malouines;FM Micronésie;FO Îles Féroé;FR France
GA Gabon;GB Royaume-Uni;GD Grenade;GE Géorgie;GF Guyane;GG Guernesey;GH Ghana;GI Gibraltar;GL Groenland;GM Gambie;GN Guinée;GP Guadeloupe;GQ Guinée équatoriale;GR Grèce;GT Guatemala;GU Guam;GW Guinée-Bissau;GY Guyana
HK Hong Kong;HN Honduras;HR Croatie;HT Haïti;HU Hongrie;ID Indonésie;IE Irlande;IL Israël;IM Île de Man;IN Inde;IO Territoire britannique de l'océan Indien;IQ Irak;IR Iran;IS Islande;IT Italie;JE Jersey;JM Jamaïque;JO Jordanie;JP Japon
KE Kenya;KG Kirghizistan;KH Cambodge;KI Kiribati;KM Comores;KN Saint-Christophe-et-Niévès;KP Corée du Nord;KR Corée du Sud;KW Koweït;KY Îles Caïmans;KZ Kazakhstan;LA Laos;LB Liban;LC Sainte-Lucie;LI Liechtenstein;LK Sri Lanka;LR Liberia;LS Lesotho;LT Lituanie;LU Luxembourg;LV Lettonie;LY Libye
MA Maroc;MC Monaco;MD Moldavie;ME Monténégro;MF Saint-Martin;MG Madagascar;MH Îles Marshall;MK Macédoine du Nord;ML Mali;MM Myanmar;MN Mongolie;MO Macao;MP Îles Mariannes du Nord;MQ Martinique;MR Mauritanie;MS Montserrat;MT Malte;MU Maurice;MV Maldives;MW Malawi;MX Mexique;MY Malaisie;MZ Mozambique
NA Namibie;NC Nouvelle-Calédonie;NE Niger;NF Île Norfolk;NG Nigeria;NI Nicaragua;NL Pays-Bas;NO Norvège;NP Népal;NR Nauru;NU Niue;NZ Nouvelle-Zélande;OM Oman;PA Panama;PE Pérou;PF Polynésie française;PG Papouasie-Nouvelle-Guinée;PH Philippines;PK Pakistan;PL Pologne;PM Saint-Pierre-et-Miquelon;PN Îles Pitcairn;PR Porto Rico;PS Palestine;PT Portugal;PW Palaos;PY Paraguay
QA Qatar;RE La Réunion;RO Roumanie;RS Serbie;RU Russie;RW Rwanda;SA Arabie saoudite;SB Îles Salomon;SC Seychelles;SD Soudan;SE Suède;SG Singapour;SH Sainte-Hélène;SI Slovénie;SJ Svalbard et Jan Mayen;SK Slovaquie;SL Sierra Leone;SM Saint-Marin;SN Sénégal;SO Somalie;SR Suriname;SS Soudan du Sud;ST Sao Tomé-et-Principe;SV Salvador;SX Saint-Martin (NL);SY Syrie;SZ Eswatini
TC Îles Turques-et-Caïques;TD Tchad;TF Terres australes françaises;TG Togo;TH Thaïlande;TJ Tadjikistan;TK Tokelau;TL Timor oriental;TM Turkménistan;TN Tunisie;TO Tonga;TR Turquie;TT Trinité-et-Tobago;TV Tuvalu;TW Taïwan;TZ Tanzanie;UA Ukraine;UG Ouganda;UM Îles mineures (États-Unis);US États-Unis;UY Uruguay;UZ Ouzbékistan
VA Vatican;VC Saint-Vincent-et-les-Grenadines;VE Venezuela;VG Îles Vierges britanniques;VI Îles Vierges américaines;VN Viêt Nam;VU Vanuatu;WF Wallis-et-Futuna;WS Samoa;XK Kosovo;YE Yémen;YT Mayotte;ZA Afrique du Sud;ZM Zambie;ZW Zimbabwe"""
COUNTRIES = tuple((c[:2], c[3:]) for line in _COUNTRIES.splitlines() for c in line.split(";"))
_LANGUAGES = """fr français;en anglais;de allemand;es espagnol;it italien;pt portugais;nl néerlandais;af afrikaans;an aragonais;ar arabe;bg bulgare;bn bengali;br breton;cs tchèque;cy gallois;da danois;et estonien;eu basque;fa persan;fi finnois;ga irlandais;hi hindi;hr croate;hu hongrois;id indonésien;is islandais;ja japonais;ko coréen;lt lituanien;lv letton;mr marathi;ms malais;ne népalais;no norvégien;pa pendjabi;pl polonais;ro roumain;ru russe;sl slovène;so somali;sq albanais;sr serbe;sv suédois;sw swahili;th thaï;tr turc;uk ukrainien;ur ourdou;vi vietnamien;zh chinois"""
LANGUAGES = tuple((c[:2], c[3:]) for c in _LANGUAGES.split(";"))
SENSITIVE = (("iban", "IBAN (clé vérifiée)"), ("card", "Carte bancaire (clé de Luhn vérifiée)"), ("nir", "Numéro de sécurité sociale français (clé vérifiée)"),
             ("custom", "Motif personnalisé"))
DAYS = (("lun", "lundi"), ("mar", "mardi"), ("mer", "mercredi"), ("jeu", "jeudi"), ("ven", "vendredi"), ("sam", "samedi"), ("dim", "dimanche"))
LIST_KINDS = (("senders", "Expéditeurs (adresses et domaines)"), ("domains", "Domaines"), ("ip", "Adresses et réseaux IP"), ("words", "Mots et expressions"))


# --------------------------------------------------------------------------- champs

def _f(label, kind, group, **extra):
    return {"label": label, "type": kind, "group": group, **extra}


# `label` : début de phrase dans les descriptions ; `short` : liste déroulante du formulaire ; `dir` : « in » = sans objet au départ.
# `fact` : fait lu par le moteur ; `lists` : genres de listes nommées acceptés par « est dans la liste ».
FIELDS = {
    "spam": _f("Score de spam", "number", "Scores", min=0, max=100, fact="spam"),
    "malware": _f("Score de logiciel malveillant", "number", "Scores", min=0, max=100, fact="malware"),
    "phish": _f("Score d'hameçonnage", "number", "Scores", min=0, max=100, fact="phish"),
    "impostor": _f("Score d'usurpation et de fraude", "number", "Scores", min=0, max=100, fact="impostor"),
    "bulk": _f("Score de courrier en masse", "number", "Scores", min=0, max=100, fact="bulk"),
    "score": _f("Score Rspamd brut", "number", "Scores", min=-100, max=1000, fact="raw"),
    "sender": _f("Adresse de l'expéditeur", "text", "Expéditeur", fact="senders", lists=("senders", "domains"), short="Adresse de l'expéditeur (affichée ou enveloppe)"),
    "from_addr": _f("Adresse affichée de l'expéditeur (From)", "text", "Expéditeur", fact="from_addr", lists=("senders", "domains")),
    "env_from": _f("Expéditeur d'enveloppe", "text", "Expéditeur", fact="env_from", lists=("senders", "domains")),
    "from_name": _f("Nom d'affichage de l'expéditeur", "text", "Expéditeur", fact="from_name", lists=("words",)),
    "sender_group": _f("Expéditeur", "group", "Expéditeur", fact="senders", short="Groupe de l'expéditeur"),
    "auth_user": _f("Compte authentifié (SMTP)", "text", "Expéditeur", fact="auth_user", dir="out"),
    "first_contact": _f("Premier contact : l'expéditeur n'a jamais écrit à ces destinataires", "bool", "Expéditeur", fact="first_contact", dir="in",
                        label_no="L'expéditeur est déjà connu des destinataires", short="Premier contact"),
    "blocklist": _f("L'expéditeur est sur la liste de blocage", "bool", "Expéditeur", fact="blocklist", dir="in", label_no="L'expéditeur n'est pas sur la liste de blocage",
                    short="Expéditeur sur la liste de blocage"),
    "safelist": _f("L'expéditeur est sur la liste sûre (authentifié)", "bool", "Expéditeur", fact="safelist", dir="in", label_no="L'expéditeur n'est pas sur la liste sûre",
                   short="Expéditeur sur la liste sûre (authentifié)"),
    "recipient": _f("Adresse d'un destinataire", "text", "Destinataire", fact="recipients", lists=("senders", "domains")),
    "recipient_group": _f("Un destinataire", "group", "Destinataire", fact="recipients", short="Groupe d'un destinataire"),
    "rcpt_count": _f("Nombre de destinataires", "number", "Destinataire", min=0, max=10000, fact="rcpt_count"),
    "ip": _f("Adresse IP du serveur d'envoi", "ip", "Serveur d'envoi", fact="ip", lists=("ip",)),
    "country": _f("Pays du serveur d'envoi", "choice", "Serveur d'envoi", fact="country", dir="in", choices=COUNTRIES),
    "hostname": _f("Nom du serveur d'envoi (DNS inverse)", "text", "Serveur d'envoi", fact="hostname", lists=("domains",)),
    "helo": _f("Nom annoncé par le serveur (HELO)", "text", "Serveur d'envoi", fact="helo", lists=("domains",)),
    "spf": _f("SPF", "symbols", "Authentification", dir="in", choices=SPF),
    "dkim": _f("DKIM", "symbols", "Authentification", dir="in", choices=DKIM),
    "dmarc": _f("DMARC", "symbols", "Authentification", dir="in", choices=DMARC),
    "arc": _f("ARC", "symbols", "Authentification", dir="in", choices=ARC),
    "dmarc_reject": _f("Échec DMARC avec politique « reject »", "bool", "Authentification", fact="dmarc_reject", dir="in",
                       label_no="Pas d'échec DMARC avec politique « reject »", short="Échec DMARC (politique « reject »)"),
    "subject": _f("Objet", "text", "Contenu", fact="subject", lists=("words",)),
    "body": _f("Texte du message", "text", "Contenu", fact="body", lists=("words",), ops=("contains", "regex", "in_list")),
    "header": _f("En-tête", "header", "Contenu", fact="headers", lists=("words",), short="En-tête (au choix)"),
    "language": _f("Langue du texte", "choice", "Contenu", fact="languages", choices=LANGUAGES),
    "size": _f("Taille du message", "number", "Contenu", min=0, max=500, fact="size", unit="Mo", scale=1048576),
    "sensitive": _f("Contenu sensible", "sensitive", "Contenu", choices=SENSITIVE),
    "att_present": _f("Le message a une pièce jointe", "bool", "Pièces jointes", fact="att_present", label_no="Le message n'a pas de pièce jointe",
                      short="Présence d'une pièce jointe"),
    "att_count": _f("Nombre de pièces jointes", "number", "Pièces jointes", min=0, max=1000, fact="att_count"),
    "att_name": _f("Nom d'une pièce jointe", "text", "Pièces jointes", fact="att_names", lists=("words",)),
    "att_ext": _f("Extension d'une pièce jointe", "tokens", "Pièces jointes", fact="att_exts", short="Extension d'une pièce jointe (archives comprises)"),
    "att_type": _f("Type MIME d'une pièce jointe", "text", "Pièces jointes", fact="att_types", short="Type d'une pièce jointe (MIME)"),
    "att_size": _f("Taille de la plus grosse pièce jointe", "number", "Pièces jointes", min=0, max=500, fact="att_max_size", unit="Mo", scale=1048576),
    "url_domain": _f("Domaine d'un lien", "text", "Liens", fact="url_hosts", lists=("domains",)),
    "url_count": _f("Nombre de liens", "number", "Liens", min=0, max=10000, fact="url_count"),
    "verdict": _f("Verdict d'un moteur d'analyse", "symbols", "Verdicts", choices=None),
    "policy": _f("Politique d'un moteur", "symbols", "Verdicts", choices=POLICY, short="Politique d'un moteur (rejeter, quarantaine, marquer)"),
    "symbol": _f("Règle Rspamd déclenchée", "symbol", "Verdicts"),
    "schedule": _f("Réception", "schedule", "Moment", short="Jour et heure de réception"),
}
FIELD_SHORT = {k: v.get("short", v["label"]) for k, v in FIELDS.items()}
GROUPS = tuple(dict.fromkeys(v["group"] for v in FIELDS.values()))

OPS = {
    "number": (">=", "<=", "=="), "bool": ("is",), "symbol": ("present", "absent"), "ip": ("in", "in_list"), "choice": ("in",), "symbols": ("in",),
    "text": ("contains", "equals", "starts_with", "ends_with", "regex", "in_list"), "tokens": ("in",), "group": ("in",), "schedule": ("in",),
    "header": ("exists", "contains", "equals", "starts_with", "ends_with", "regex", "in_list"), "sensitive": ("found",),
}
OP_LABELS = {   # opérateur -> (forme affirmative, forme négative)
    ">=": ("≥", ""), "<=": ("≤", ""), "==": ("=", ""), "present": ("est déclenchée", ""), "absent": ("n'est pas déclenchée", ""),
    "contains": ("contient", "ne contient pas"), "equals": ("est égale à", "n'est pas égale à"), "starts_with": ("commence par", "ne commence pas par"),
    "ends_with": ("se termine par", "ne se termine pas par"), "regex": ("correspond à l'expression", "ne correspond pas à l'expression"),
    "in_list": ("est dans la liste", "n'est pas dans la liste"), "in": ("est parmi", "n'est pas parmi"), "exists": ("est présent", "est absent"),
    "found": ("est présent", "est absent"),
}
SYMBOL_TEXT = {   # symboles des listes personnelles : (affirmation, négation)
    "SPAMBUNTU_USER_BLOCK": ("Le destinataire a bloqué cet expéditeur", "Le destinataire n'a pas bloqué cet expéditeur"),
    "SPAMBUNTU_USER_SAFE": ("L'expéditeur est sûr pour le destinataire (authentifié)", "L'expéditeur n'est pas sûr pour le destinataire"),
}
_NEGATABLE = ("ip", "choice", "symbols", "text", "tokens", "group", "schedule", "header", "sensitive")


def ops_for(field: str) -> tuple:
    spec = FIELDS[field]
    ops = spec.get("ops") or OPS[spec["type"]]
    return ops if spec.get("lists") else tuple(o for o in ops if o != "in_list")


def choices_for(field: str) -> list:
    """[(clé, libellé, rubrique)] proposés pour un champ à choix."""
    if field == "verdict":
        return verdict_choices()
    out = [(c[0], c[1], "") for c in FIELDS[field].get("choices") or ()]
    return sorted(out, key=lambda c: fold(c[1])) if field == "country" else out


# --------------------------------------------------------------------------- repli de casse et d'accents (partagé avec Lua par la configuration)

def _fold_table() -> dict:
    """Caractère -> forme comparée : sans accent, en minuscules, espaces insécables ramenés à l'espace, caractères invisibles retirés."""
    table = {}
    for code in (*range(0xC0, 0x250), *range(0x1E00, 0x1F00), *range(0x370, 0x530), *range(0xFF01, 0xFF5F)):
        char = chr(code)
        base = "".join(c for c in unicodedata.normalize("NFKD", char) if not unicodedata.combining(c)).lower()
        if base and base != char and not any(ord(c) > 127 and unicodedata.combining(c) for c in base):
            table[char] = base
    table.update({"œ": "oe", "Œ": "oe", "æ": "ae", "Æ": "ae", "ß": "ss", "ø": "o", "Ø": "o", "ł": "l", "Ł": "l", "đ": "d", "Đ": "d", "’": "'", "‘": "'", "ʼ": "'"})
    for code in range(0x300, 0x370):
        table[chr(code)] = ""
    table.update(clean_table())
    return table


def clean_table() -> dict:
    """Espaces typographiques et caractères invisibles : traités de la même façon par toutes les comparaisons de texte."""
    table = {chr(c): " " for c in (0xA0, 0x1680, *range(0x2000, 0x200B), 0x202F, 0x205F, 0x3000, 0x2028, 0x2029, 0x85)}
    table.update({chr(c): "" for c in (0xAD, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF)})
    return table


FOLD, CLEAN = _fold_table(), clean_table()
_FOLD_TR, _CLEAN_TR = str.maketrans(FOLD), str.maketrans(CLEAN)
_ASCII_LOWER = {c: c + 32 for c in range(65, 91)}
_SPACES = re.compile(r"[ \t\r\n\f\v]+")


def squeeze(text: str) -> str:
    """Texte vu par les expressions régulières et la recherche de contenu sensible : espaces réduits, casse et accents gardés."""
    return _SPACES.sub(" ", text.translate(_CLEAN_TR)).strip(" ")


def fold(text: str) -> str:
    """Texte vu par les comparaisons ordinaires : ni casse, ni accents, espaces réduits."""
    return _SPACES.sub(" ", text.translate(_FOLD_TR).translate(_ASCII_LOWER)).strip(" ")


# --------------------------------------------------------------------------- contrôle des valeurs

TEXT_VALUE_RE = re.compile(r"[^\x00-\x1f\x7f]{1,%d}" % MAX_TEXT)
SYMBOL_RE = re.compile(r"[A-Z][A-Z0-9_]{2,63}")
HEADER_FIELD_RE = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,63}")
LIST_ID_RE = re.compile(r"[a-z][a-z0-9_]{1,39}")
GROUP_REF_RE = re.compile(r"[^\x00-\x1f\x7f;\"\\]{1,200}")
EXT_RE = re.compile(r"[a-z0-9][a-z0-9_+-]{0,15}")


def number(value, label, low, high):
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise RulesError(f"{label} : valeur numérique attendue")
    try:
        n = float(str(value).strip().replace(",", "."))
    except ValueError:
        raise RulesError(f"{label} : valeur numérique attendue") from None
    if not low <= n <= high:                                   # faux aussi pour « nan »
        raise RulesError(f"{label} : la valeur doit être comprise entre {low:g} et {high:g}")
    return int(n) if n == int(n) else round(n, 2)


def _keys(value, label: str) -> list:
    if isinstance(value, str):
        value = [v for v in re.split(r"[,;\s]+", value.strip()) if v]
    if not isinstance(value, list) or not value or len(value) > MAX_TOKENS or not all(isinstance(v, str) for v in value):
        raise RulesError(f"« {label} » : choisissez de 1 à {MAX_TOKENS} valeurs")
    return list(dict.fromkeys(value))


def validate_regex(value, label: str = "Expression régulière") -> str:
    """Expression comprise de la même façon par Python et par PCRE, et sans construction au coût explosif."""
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_REGEX or re.search(r"[\x00-\x1f\x7f]", value):
        raise RulesError(f"{label} : expression de 1 à {MAX_REGEX} caractères attendue, sur une ligne")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error")                     # « [[ » et autres écritures ambiguës
            compiled = re.compile(value, re.I)
            tree = re._parser.parse(value, re.I)               # noqa: SLF001 - seule façon de lire la structure de l'expression
    except (re.error, Warning, OverflowError, RecursionError) as exc:
        raise RulesError(f"{label} : expression illisible ({exc})") from None
    if compiled.fullmatch("") is not None:
        raise RulesError(f"{label} : cette expression accepte un texte vide, elle correspondrait à tout")
    _walk_regex(tree, False, label)
    if re.search(r"\(\?|\\[ZNuUpPxkgG0-9]|\[\[:", re.sub(r"\(\?:|\\\\", "", value)):
        raise RulesError(f"{label} : seuls les groupes ( ) et (?: ), les classes [ ], \\d \\w \\s \\b et les répétitions sont acceptés")
    return value


def _walk_regex(tree, repeated: bool, label: str) -> None:
    unbounded = 0
    for op, arg in tree:
        name = str(op)
        if name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            low, high, sub = arg
            if name == "POSSESSIVE_REPEAT":
                raise RulesError(f"{label} : répétition possessive non acceptée")
            endless = int(high) >= int(re._constants.MAXREPEAT)             # noqa: SLF001 - « * », « + » ou « {2,} »
            if (repeated and high != low and int(high) > 1) or (not endless and int(high) * max(1, len(sub)) > 1000) or int(low) > 1000:
                raise RulesError(f"{label} : répétition imbriquée ou trop grande, elle ralentirait l'analyse")
            unbounded += endless
            _walk_regex(sub, repeated or int(high) > 1, label)
        elif name == "SUBPATTERN":
            _walk_regex(arg[-1], repeated, label)
        elif name == "BRANCH":
            for branch in arg[1]:
                _walk_regex(branch, repeated, label)
        elif name in ("GROUPREF", "GROUPREF_EXISTS", "ASSERT", "ASSERT_NOT", "ATOMIC_GROUP"):
            raise RulesError(f"{label} : référence arrière et assertion non acceptées")
    if unbounded > 3:
        raise RulesError(f"{label} : trois répétitions sans limite (* ou +) au plus")


def _network(value, label: str) -> str:
    try:
        net = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        raise RulesError(f"« {label} » : adresse ou réseau invalide « {value[:60]} »") from None
    if net.prefixlen == 0:
        raise RulesError(f"« {label} » : un réseau « tout internet » est refusé")
    return str(net.network_address) if net.num_addresses == 1 else str(net)


def _clock(value, label: str) -> str:
    m = re.fullmatch(r"(\d{1,2})[:hH](\d{2})?", str(value).strip())
    if not m or int(m[1]) > 24 or int(m[2] or 0) > 59 or (int(m[1]) == 24 and int(m[2] or 0)):
        raise RulesError(f"« {label} » : heure invalide « {str(value)[:20]} » (exemple : 08:30)")
    return f"{int(m[1]) % 24:02d}:{int(m[2] or 0):02d}"


def parse_schedule(value) -> dict:
    """« lun-ven 08:00-18:00 », « sam, dim », « tous 20:00-07:00 » ou {"days", "start", "end"}."""
    label, names = FIELDS["schedule"]["short"], [d for d, _ in DAYS]
    if isinstance(value, dict):
        if set(value) != {"days", "start", "end"} or not isinstance(value["days"], list):
            raise RulesError(f"« {label} » : plage mal formée")
        days, start, end = [str(d) for d in value["days"]], value["start"], value["end"]
    else:
        text = str(value).strip().lower()
        m = re.search(r"(\d{1,2}[:h]\d{0,2})\s*(?:-|à|a)\s*(\d{1,2}[:h]\d{0,2})\s*$", text)
        start, end = (m[1], m[2]) if m else ("00:00", "00:00")
        days = []
        for part in re.split(r"[,\s]+", text[:m.start()].strip() if m else text):
            a, sep, b = part.partition("-")
            a, b = a[:3], b[:3]
            if part in ("tous", "toujours", ""):
                days += names if part or m else []
            elif a in names and (not sep or b in names):
                i, j = names.index(a), names.index(b) if sep else names.index(a)
                days += names[i:j + 1] if i <= j else names[i:] + names[:j + 1]
            else:
                raise RulesError(f"« {label} » : jour inconnu « {part[:20]} » (lun, mar, mer, jeu, ven, sam, dim ou tous)")
    if not days or set(days) - set(names):
        raise RulesError(f"« {label} » : choisissez au moins un jour")
    return {"days": [d for d in names if d in days], "start": _clock(start, label), "end": _clock(end, label)}


def parse_sensitive(value) -> dict:
    """« iban, card ; min 2 ; motif REF-\\d+ » ou {"types", "min", "pattern"}."""
    label = FIELDS["sensitive"]["label"]
    if isinstance(value, dict):
        if set(value) - {"types", "min", "pattern"}:
            raise RulesError(f"« {label} » : réglage inconnu")
        types, minimum, pattern = value.get("types"), value.get("min", 1), value.get("pattern", "")
    else:
        head, _, pattern = str(value).partition("motif ")
        parts = [p.strip() for p in head.split(";")]
        minimum = next((p[3:].strip() for p in parts if p.startswith("min")), 1)
        types, pattern = [t for t in re.split(r"[,\s]+", parts[0]) if t], pattern.strip()
    types = _keys(types, label)
    if set(types) - {k for k, _ in SENSITIVE}:
        raise RulesError(f"« {label} » : type inconnu (iban, card, nir ou custom)")
    out = {"types": [k for k, _ in SENSITIVE if k in types], "min": number(minimum, "Nombre d'occurrences", 1, 1000)}
    if out["min"] != int(out["min"]):
        raise RulesError("Nombre d'occurrences : nombre entier attendu")
    if "custom" in types:
        out["pattern"] = validate_regex(pattern, "Motif personnalisé")
    return out


def validate_condition(raw) -> dict:
    """Condition normalisée : seules les clés utiles sont gardées, une ancienne condition (0.3.0) reste identique."""
    if not isinstance(raw, dict) or set(raw) - {"field", "op", "value", "not", "name"}:
        raise RulesError("Condition mal formée")
    field, op, value, negated = raw.get("field"), raw.get("op"), raw.get("value"), raw.get("not", False)
    spec = FIELDS.get(field) if isinstance(field, str) else None
    if spec is None:
        raise RulesError(f"Champ de condition inconnu : {str(field)[:40]!r}")
    kind, label = spec["type"], FIELD_SHORT[field]
    if op not in ops_for(field):
        raise RulesError(f"« {label} » : opérateur {str(op)[:20]!r} incompatible")
    if not isinstance(negated, bool) or (negated and kind not in _NEGATABLE):
        raise RulesError(f"« {label} » : négation impossible")
    out = {"field": field, "op": op}
    if kind == "number":
        value = number(value, label, spec["min"], spec["max"])
    elif kind == "bool":
        if not isinstance(value, bool):
            raise RulesError(f"« {label} » : choisissez vrai ou faux")
    elif kind == "symbol":
        if not isinstance(value, str) or not SYMBOL_RE.fullmatch(value.strip().upper()):
            raise RulesError("Nom de règle Rspamd invalide (majuscules, chiffres et _)")
        value = value.strip().upper()
    elif op == "in_list":
        if not isinstance(value, str) or not LIST_ID_RE.fullmatch(value):
            raise RulesError(f"« {label} » : choisissez une liste")
    elif op == "regex":
        value = validate_regex(value, f"« {label} »")
    elif kind == "group":
        if not isinstance(value, str) or not GROUP_REF_RE.fullmatch(value.strip()):
            raise RulesError(f"« {label} » : choisissez un groupe")
        value = value.strip()
    elif kind == "ip":
        value = [_network(v, label) for v in _keys(value, label)]
        value = list(dict.fromkeys(value))
    elif kind == "tokens":
        value = [v.lower().lstrip(".*") for v in _keys(value, label)]
        if not all(EXT_RE.fullmatch(v) for v in value):
            raise RulesError(f"« {label} » : extensions séparées par des virgules attendues (exe, js, iso)")
    elif kind in ("choice", "symbols"):
        value = _keys(value, label)
        allowed = {c[0] for c in choices_for(field)}
        if field == "country":
            value = [v.upper() for v in value]
        bad = [v for v in value if v not in allowed and not (field == "verdict" and SYMBOL_RE.fullmatch(v))]
        if bad:
            raise RulesError(f"« {label} » : valeur inconnue « {bad[0][:40]} »")
    elif kind == "schedule":
        value = parse_schedule(value)
    elif kind == "sensitive":
        value = parse_sensitive(value)
    elif op == "exists":
        value = ""
    else:
        if not isinstance(value, str) or not TEXT_VALUE_RE.fullmatch(value.strip()):
            raise RulesError(f"« {label} » : texte de 1 à {MAX_TEXT} caractères attendu")
        value = value.strip()
        if field in ("sender", "recipient", "from_addr", "env_from", "hostname", "helo", "url_domain", "att_type"):
            value = value.lower()
        if not fold(value):
            raise RulesError(f"« {label} » : ce texte ne contient que des caractères invisibles")
    if kind == "header":
        name = raw.get("name")
        if not isinstance(name, str) or not HEADER_FIELD_RE.fullmatch(name.strip().rstrip(":")):
            raise RulesError("Nom d'en-tête invalide (exemple : X-Mailer)")
        out["name"] = name.strip().rstrip(":")
    elif raw.get("name"):
        raise RulesError(f"« {label} » : nom d'en-tête inattendu")
    out["value"] = value
    if negated:
        out["not"] = True
    return out


# --------------------------------------------------------------------------- forme en texte (formulaire) et en français

def value_text(cond: dict) -> str:
    """Valeur d'une condition sous la forme saisie dans le formulaire."""
    value, kind = cond.get("value", ""), FIELDS.get(cond.get("field"), {}).get("type")
    if isinstance(value, bool):
        return ""
    if isinstance(value, list):
        return ", ".join(str(v) for v in value)
    if isinstance(value, dict) and kind == "schedule":
        return f"{days_text(value.get('days', []), short=True)} {value.get('start', '')}-{value.get('end', '')}"
    if isinstance(value, dict):
        text = ", ".join(value.get("types", [])) + f" ; min {value.get('min', 1)}"
        return text + (f" ; motif {value['pattern']}" if value.get("pattern") else "")
    return str(value)


def days_text(days: list, short: bool = False) -> str:
    names = [d for d, _ in DAYS]
    index = [names.index(d) for d in days if d in names]
    if len(index) == 7:
        return "tous" if short else "tous les jours"
    label = (lambda i: names[i]) if short else (lambda i: DAYS[i][1])
    if len(index) > 2 and index == list(range(index[0], index[-1] + 1)):
        return f"{label(index[0])}-{label(index[-1])}" if short else f"du {label(index[0])} au {label(index[-1])}"
    return ", ".join(label(i) for i in index)


def describe_condition(cond: dict, names: dict | None = None) -> str:
    """Phrase courte. `names` : {"lists": {id: nom}, "groups": {id: nom}} pour afficher des noms plutôt que des identifiants."""
    field, op, value, names = cond["field"], cond["op"], cond["value"], names or {}
    spec = FIELDS[field]
    kind, label = spec["type"], spec["label"]
    if kind == "bool":
        return label if value else spec["label_no"]
    if kind == "symbol":
        text = SYMBOL_TEXT.get(value)
        return text[op == "absent"] if text else f"Règle Rspamd {value} {OP_LABELS[op][0]}"
    if field == "policy" and not cond.get("not") and len({v.partition("_")[0] for v in value}) == 1:
        engines_ = [label for v in value for key, label in POLICY_ENGINES if v.endswith("_" + key)]
        return f"Une politique demande de {dict(POLICY_ACTIONS)[value[0].partition('_')[0]]} : {', '.join(engines_)}"
    if kind == "number":
        return f"{label} {OP_LABELS[op][0]} {value}" + (f" {spec['unit']}" if spec.get("unit") else "")
    verb = OP_LABELS[op][1 if cond.get("not") else 0]
    negated = bool(cond.get("not"))
    if kind == "header":
        label = f"{label} {cond['name']}"
        if op == "exists":
            return f"{label} {verb}"
    if op == "in_list":
        return f"{label} {verb} « {names.get('lists', {}).get(value, value)} »"
    if kind == "group":
        return f"{label} {'hors du' if negated else 'du'} groupe « {names.get('groups', {}).get(value, value)} »"
    if kind == "schedule":
        hours = "" if value["start"] == value["end"] else f", de {value['start']} à {value['end']}"
        return f"{label} {'en dehors de : ' if negated else ''}{days_text(value['days'])}{hours}"
    if kind == "sensitive":
        labels = {k: v.split(" (")[0] for k, v in SENSITIVE}
        what = " ou ".join(labels[t] + (f" « {value['pattern']} »" if t == "custom" else "") for t in value["types"])
        return f"{'Aucun contenu sensible' if negated else label} : {what}" + (f" (au moins {value['min']})" if value["min"] > 1 else "")
    if kind in ("choice", "symbols"):
        labels = {c[0]: (f"{c[2]} : {c[1]}" if c[2] else c[1]) for c in choices_for(field)}
        return f"{label} {'≠' if negated else ':'} {' ou '.join(labels.get(v, v) for v in value)}"
    if kind in ("ip", "tokens"):
        return f"{label} {'≠' if negated else ':'} {', '.join(value)}"
    return f"{label} {verb} « {value} »"


# --------------------------------------------------------------------------- traduction pour le moteur

def compile_condition(cond: dict) -> dict:
    """Condition validée -> primitive du moteur : num, bool, sym, text, re, list, set, ip, group, time, dlp."""
    field, op, value = cond["field"], cond["op"], cond["value"]
    spec = FIELDS[field]
    kind = spec["type"]
    out: dict = {"t": kind, "f": spec.get("fact", "")}
    if kind == "number":
        return {"t": "num", "f": spec["fact"], "op": op, "v": value * spec.get("scale", 1)}
    if kind == "bool":
        return {"t": "bool", "f": spec["fact"], "v": value}
    if kind == "symbol":
        return {"t": "sym", "any": [value], "has": [], "neg": op == "absent"}
    if kind == "symbols":
        if field == "verdict":
            exact, contains = verdict_symbols(value)
            out = {"t": "sym", "any": list(exact), "has": list(contains)}
        else:
            table = {c[0]: c[2] for c in spec["choices"]}
            out = {"t": "sym", "any": [s for v in value for s in table[v]], "has": []}
            if field != "policy":            # contrôle non effectué (panne DNS, moteur absent) : ni vrai, ni « différent de »
                out["known"] = [s for c in spec["choices"] for s in c[2]]
    elif kind == "header":
        out = {"t": "text", "f": "headers", "name": cond["name"].lower(), "op": op, "v": fold(value) if op not in ("regex", "in_list") else value}
    elif kind == "text":
        out = {"t": "text", "f": spec["fact"], "op": op, "v": fold(value) if op not in ("regex", "in_list") else value}
    elif kind in ("choice", "tokens"):
        out = {"t": "set", "f": spec["fact"], "v": list(value)}
        if kind == "choice":
            out["known"] = True
    elif kind == "ip":
        out = {"t": "ip", "f": "ip", "op": op, "v": value}
    elif kind == "group":
        out = {"t": "group", "f": spec["fact"], "v": value}
    elif kind == "schedule":
        names = [d for d, _ in DAYS]
        minutes = lambda t: int(t[:2]) * 60 + int(t[3:])       # noqa: E731
        out = {"t": "time", "days": [names.index(d) + 1 for d in value["days"]], "from": minutes(value["start"]), "to": minutes(value["end"])}
    elif kind == "sensitive":
        out = {"t": "dlp", "kinds": value["types"], "min": value["min"], "re": value.get("pattern", "")}
    if cond.get("not"):
        out["neg"] = True
    return out
