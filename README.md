<div align="center">

<p><img src="docs/img/logo-fss.png" alt="Logo de la Faculté des Sciences de Sfax" width="96"></p>

# Snowflake 2024 (UNC5537) : reconstitution et détection

[![tableau de bord](https://img.shields.io/badge/en%20ligne-tableau%20de%20bord-334155)](https://amalkaraoud.github.io/snowflake-securite-reseaux/)
[![ATT&CK Navigator](https://img.shields.io/badge/ATT%26CK-Navigator-334155)](https://mitre-attack.github.io/attack-navigator/#layerURL=https%3A%2F%2Fraw.githubusercontent.com%2FAmalkaraoud%2Fsnowflake-securite-reseaux%2Fmain%2Fcode%2Fdocs%2Fattack%2Func5537_layer.json)

</div>

Projet du module **Sécurité des réseaux** par **Amal Karaoud et Mahdi Ghozzi**, master professionnel Systèmes, réseaux et cloud computing, Faculté des sciences de Sfax (décembre 2026).

En 2024, le groupe que Mandiant nomme **UNC5537** s'est connecté à des comptes clients Snowflake avec des mots de passe volés, puis a copié des données et extorqué les victimes. Mandiant a notifié environ 165 organisations potentiellement exposées et relève trois absences côté clients : MFA, renouvellement des identifiants volés et liste d'adresses autorisées.

> **Question étudiée :** peut-on reconstituer et détecter une telle attaque à partir des journaux d'authentification et de requêtes, et quels contrôles auraient refusé les connexions ?

Nous y répondons avec un laboratoire **entièrement synthétique**. Les résultats ci-dessous ne mesurent pas un taux de détection sur un compte réel.

**Sommaire :** [Démarrage rapide](#démarrage-rapide) · [Rapport](#le-rapport-en-bref) · [Présentation](#la-présentation) · [Démonstration](#lancer-la-démonstration) · [Tests](#tests) · [Organisation](#organisation-du-dépôt) · [Auteurs](#auteurs) · [Droits](#droits-dutilisation)

## Démarrage rapide

```bash
git clone https://github.com/Amalkaraoud/snowflake-securite-reseaux.git
cd snowflake-securite-reseaux/code
python run_demo.py
```

<table>
<tr><td><strong>Prérequis</strong></td><td>Python 3.10 ou plus ; Git et pytest pour les tests</td></tr>
<tr><td><strong>Technologies</strong></td><td>Python (bibliothèque standard), SQL (SQLite pour la démonstration), HTML/JavaScript</td></tr>
<tr><td><strong>Domaines</strong></td><td>Détection, analyse de journaux, contrôle d'accès, sécurité cloud et réseau</td></tr>
<tr><td><strong>État</strong></td><td>Prototype pédagogique, non validé sur un compte Snowflake réel</td></tr>
</table>

###  [Ouvrir le tableau de bord interactif](https://amalkaraoud.github.io/snowflake-securite-reseaux/)

Cliquez sur **Replay the attack** pour rejouer l'attaque, activez **Enforce MFA** ou **Network policy**, puis cliquez sur une connexion pour suivre la jointure `LOGIN_HISTORY → SESSIONS → QUERY_HISTORY`. L'interface du tableau de bord est en anglais.

<p align="center">
  <a href="https://amalkaraoud.github.io/snowflake-securite-reseaux/"><img src="docs/img/dashboard.png" alt="Tableau de bord : 4 jours 6 heures d'exposition, 8 990 039 lignes déchargées, 24 fichiers, 10 alertes, et toutes les connexions du laboratoire par jour et par heure" width="100%"></a>
</p>

<p align="center">
  <img src="docs/img/demo.gif" alt="Démonstration accélérée : préparation des journaux, détection, requêtes SQL, chronologie, politiques d'accès, limites et réseau" width="100%">
  <br><sub>Aperçu accéléré : sorties réelles des scripts, rejouées en montage. <a href="demo/Demo_Snowflake_Karaoud_Ghozzi.mp4">Vidéo complète (4 min 19, sans son)</a>.</sub>
</p>

| Livrable | Emplacement |
|---|---|
| Rapport (13 pages) | [PDF](rapport/Rapport_Snowflake_Karaoud_Ghozzi.pdf) · [Word](rapport/Rapport_Snowflake_Karaoud_Ghozzi.docx) |
| Présentation (16 diapositives dont 5 annexes) | [PowerPoint](presentation/Soutenance_Snowflake_Karaoud_Ghozzi.pptx) · [aperçu PDF](presentation/Soutenance_Snowflake_Karaoud_Ghozzi_apercu.pdf) |
| Démonstration | [vidéo](demo/Demo_Snowflake_Karaoud_Ghozzi.mp4) · [sortie texte](code/demo_output/demo_run.txt) |
| Code de détection et laboratoire | [`code/`](code) |
| Preuves (essais et captures réseau) | [`preuves/`](preuves) |

## Le rapport en bref

**La chaîne d'attaque, située dans MITRE ATT&CK** (correspondance établie par nous)

```mermaid
flowchart LR
    A["Vol d'identifiants<br/>par infostealer<br/><i>T1555.003</i>"] --> B["Connexion par<br/>mot de passe seul<br/><i>T1078.004</i>"]
    B --> C["Reconnaissance<br/><i>T1033 · T1087.004</i>"]
    C --> D["Lecture des tables<br/><i>T1213.006</i>"]
    D --> E["CREATE STAGE<br/>COPY INTO<br/><i>T1074.002 · T1560</i>"]
    E --> F["GET : les données sortent<br/><i>T1567</i>"]
    F --> G["Extorsion<br/><i>T1657</i>"]
```

**L'incident réel**

```mermaid
timeline
    title Repères de la campagne
    Novembre 2020 : Plus ancienne infection liée à un identifiant utilisé
    Avril 2024 : Exfiltration des relevés AT&T du 14 au 25
    Mai 2024 : Mandiant identifie la campagne le 22 : Guide Snowflake le 30
    Juin 2024 : Alerte CISA le 3 : Rapport Mandiant le 10
    Juillet 2024 : Déclaration d'AT&T le 12
    Août 2026 : Connor Moucka plaide coupable le 5
```

**Résultats observés dans le laboratoire**

| Résultat | Ce que cela ne prouve pas |
|---|---|
| Chronologie reconstruite : 8 990 039 lignes déchargées, 24 fichiers, 4 jours 6 h avant confinement | Données et règles viennent du même projet |
| La MFA seule ou la politique réseau seule refuse les deux connexions de l'attaquant | C'est un modèle ; l'enrôlement d'un facteur par l'attaquant reste à vérifier |
| Activée avant migration, la MFA aurait refusé 42 des 98 connexions légitimes | Le chiffre dépend de l'entreprise fictive |
| 5 variantes d'exfiltration non détectées par la première version sont détectées après correction | La liste des variantes n'est pas exhaustive ; 4 contournements subsistent dans nos essais |

<p align="center">
  <a href="rapport/Rapport_Snowflake_Karaoud_Ghozzi.pdf"><img src="docs/img/report_pages.png" alt="Trois pages du rapport : synthèse, architecture et points de contrôle, techniques ATT&CK et connexions du laboratoire" width="100%"></a>
</p>

## La présentation

<p align="center">
  <a href="presentation/Soutenance_Snowflake_Karaoud_Ghozzi_apercu.pdf"><img src="docs/img/slides.png" alt="Diapositives 2 à 11 de la soutenance" width="100%"></a>
  <br><sub>Rendu LibreOffice ; l'affichage dans PowerPoint peut différer légèrement.</sub>
</p>

## Lancer la démonstration

Python 3.10 ou plus. La démonstration n'utilise que la bibliothèque standard.

```bash
cd code
python run_demo.py            # les 5 étapes, sortie dans demo_output/demo_run.txt
python run_demo.py --pause    # pause entre les étapes, pour la soutenance
```

1. **Générer les journaux** d'une entreprise fictive, ExampleCo, en avril 2024 : 6 utilisateurs, 171 tentatives de connexion, 813 requêtes.
2. **Appliquer cinq règles :**
   - SF-01 : client signalé (`rapeflake`, DBeaver Ultimate) ;
   - SF-02 : mot de passe seul depuis une nouvelle adresse externe ;
   - SF-03 : comptes qui se connectent sans second facteur ;
   - SF-04 : chaîne de déchargement et de téléchargement, notée selon le contexte ;
   - SF-05 : rejet par la politique réseau (code 390422).
3. **Rejouer les recherches en SQL** sur une copie SQLite des journaux.
4. **Reconstituer la chronologie.**
5. **Comparer quatre politiques d'accès :** sans contrôle, MFA, réseau, les deux.

Les requêtes destinées à un vrai compte sont dans [`code/detection/sql/snowflake/`](code/detection/sql/snowflake). **Elles n'ont pas été exécutées sur Snowflake.**

## Tests

```bash
cd code
pip install pytest
python -m pytest              # 59 tests, exécutés avec Python 3.13
```

Les tests vérifient les règles sur l'attaque et sur des activités légitimes proches, l'ordre de la chronologie, la concordance avec SQLite, le modèle de politiques et ses coûts, et la cohérence des fichiers générés. Ils doivent être lancés dans un dépôt Git cloné.

Les essais de contournement se lancent depuis `code/` :

```bash
python ../preuves/essais/essais_adverses.py
python ../preuves/essais/contournements_restants.py
```

## Périmètre et sécurité

Projet **descriptif et défensif**. Les actions de l'attaquant n'existent que dans des journaux synthétiques et en SQL documenté. Aucun script ne se connecte à Snowflake. La capture TLS utilise un serveur factice sur la boucle locale. Les noms de l'entreprise et des comptes sont fictifs ; les adresses des journaux viennent des plages réservées à la documentation (RFC 5737 et RFC 3849).

## Organisation du dépôt

```text
code/
  lab/            génération des journaux, modèle de politiques
  detection/      règles SF-01 à SF-05, chronologie, recherches SQL
  tests/          suite pytest
  tools/          tableau de bord et couche ATT&CK
  docs/           source du tableau de bord, couche ATT&CK
rapport/          rapport PDF et Word
presentation/     soutenance et aperçu
demo/             vidéo de démonstration
preuves/          essais de contournement, captures réseau
docs/             copie publiée du tableau de bord, aperçus de ce README
LICENSE           droits d'utilisation
```

## Sources principales

- [Mandiant, UNC5537 Targets Snowflake Customer Instances](https://cloud.google.com/blog/topics/threat-intelligence/unc5537-snowflake-data-theft-extortion), 
- [CISA, alerte du 3 juin 2024](https://www.cisa.gov/news-events/alerts/2024/06/03/snowflake-recommends-customers-take-steps-prevent-unauthorized-access)
- [Snowflake, abandon du mot de passe seul](https://docs.snowflake.com/en/user-guide/security-mfa-rollout)
- [KrebsOnSecurity, plaidoyer de culpabilité](https://krebsonsecurity.com/2026/08/canadian-man-pleads-guilty-in-snowflake-extortions/), 

La liste complète et les dates de consultation figurent dans le rapport. MITRE ATT&CK® est une marque de The MITRE Corporation.

## Auteurs

**Amal Karaoud** et **Mahdi Ghozzi**, projet en binôme.

## Droits d'utilisation

© Amal Karaoud et Mahdi Ghozzi — Tous droits réservés. La portée de cette mention, notamment pour les éléments tiers, est précisée dans le fichier [LICENSE](LICENSE).
