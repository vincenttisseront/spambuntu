"""Ressemblance visuelle des noms de domaine : empreinte d'un nom, et variantes à une faute près.

`skeleton` ramène à la même forme deux noms que l'œil confond (rn et m, 0 et o, lettres cyrilliques…). `variants` permet de
retrouver un nom proche sans connaître l'original : on compare des ensembles de variantes, qui peuvent être hachées.
"""
from __future__ import annotations

import re
import unicodedata

CONFUSABLES = {ord(pair[0]): pair[1] for pair in """аa еe оo рp сc уy хx ѕs іi јj ӏl кk һh ԁd ԛq ԝw ѵv ьb АA ВB ЕE КK МM НH ОO РP СC ТT ХX ІI ЈJ ЅS
 αa οo ρp νv ιi κk υu ΑA ΒB ΕE ΖZ ΗH ΙI ΚK ΜM ΝN ΟO ΡP ΤT ΥY ΧX օo սu հh ɡg ɑa ıi""".split()}
MIN_NEAR = 6                                # plus court : une seule lettre d'écart rapproche des noms sans rapport


def skeleton(text: str) -> str:
    """Empreinte visuelle : deux noms qui se ressemblent à l'œil ont la même."""
    text = "".join(c for c in unicodedata.normalize("NFKD", text.translate(CONFUSABLES)) if not unicodedata.combining(c)).lower().translate(CONFUSABLES)
    text = re.sub(r"[-_.]", "", text).replace("rn", "m").replace("vv", "w").replace("cl", "d")
    return text.translate(str.maketrans("01i3457", "olleast"))


def label_of(domain: str) -> str:
    """Nom choisi par le propriétaire d'un domaine enregistré, lisible : « xn--….fr » est décodé."""
    label = domain.lower().split(".", 1)[0]
    if label.startswith("xn--"):
        try:
            return label[4:].encode("ascii").decode("punycode")
        except (UnicodeError, ValueError):
            pass
    return label


def variants(domain: str) -> tuple:
    """(formes exactes, formes proches) du nom d'un domaine enregistré.

    Deux noms à une faute près (lettre en plus, en moins, remplacée ou deux lettres voisines inversées) partagent au moins une forme.
    `words` complète pour les noms composés : « partenaire-facturation » contient « partenaire »."""
    label = label_of(domain)[:63]
    whole = skeleton(label)
    near = {whole, *(whole[:i] + whole[i + 1:] for i in range(len(whole)))} if len(whole) >= MIN_NEAR else set()
    return ({whole} if len(whole) >= 4 else set()), near


def words(domain: str) -> set:
    """Mots d'un nom composé assez longs pour désigner quelqu'un, sous leur forme visuelle."""
    parts = [p for p in re.split(r"[-_]", label_of(domain)[:63]) if p]
    return {skeleton(p) for p in parts if len(p) >= MIN_NEAR} if len(parts) > 1 else set()
