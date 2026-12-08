# Vol de données clients Snowflake (UNC5537) : code du laboratoire

Amal Karaoud · Mahdi Ghozzi

Analyse défensive de journaux **synthétiques** : aucun script ne se connecte à Snowflake ni à un autre système.

## Reproduire (Python 3.10 ou plus, bibliothèque standard seule)

    python run_demo.py                  # 5 étapes, écrit demo_output/demo_run.txt
    python -m detection --section findings
    pip install pytest
    git init && git add -A              # un test lit la liste des fichiers suivis
    python -m pytest

Autres commandes : `python lab/generate_logs.py`, `python tools/build_dashboard.py`
(produit `docs/index.html`), `python tools/build_attack_layer.py`.

| Dossier | Contenu |
|---|---|
| `lab/` | générateur de journaux, données, modèle de politiques |
| `detection/` | règles SF-01 à SF-05, chronologie, requêtes SQL |
| `tests/` | tests, dont les variantes adverses (`test_robustness.py`) |
| `demo_output/` | sortie enregistrée de la démonstration (secours le jour J) |

Les requêtes de `detection/sql/snowflake/` n'ont pas été exécutées sur un compte Snowflake.
