# AI-POWERED FORENSICS
### Investigation numérique assistée par intelligence artificielle

Projet pédagogique de cybersécurité consacré à l'analyse forensique des journaux Windows (EVTX), à la simulation d'une attaque WMI et à la comparaison entre une investigation humaine et deux modèles de langage locaux.

## Objectifs

- Simuler une activité offensive WMI dans un environnement contrôlé.
- Étudier les traces numériques laissées par cette activité.
- Utiliser Ollama avec Qwen 2.5 3B et Llama 3.2 3B.
- Comparer les résultats des investigations assistées par IA.
- Réaliser une investigation humaine indépendante.
- Évaluer les avantages, limites et risques de l'IA en DFIR.

## Parcours du projet

| Section | Contenu |
|---|---|
| [01 – Simulation d'attaque](01-simulation-attaque/) | Simulation interactive d'une attaque WMI |
| [02 – Investigation IA](02-investigation-ia/) | Installation, configuration, prompts et résultats Qwen/Llama |
| [03 – Investigation humaine](03-investigation-humaine/) | Laboratoire EVTX et investigation manuelle |
| [04 – Analyse comparative](04-analyse-comparative/) | Comparaison des résultats humains et IA |
| [05 – Conclusion](05-conclusion/) | Synthèse et limites |

## Ressources

- [Présentation PowerPoint](presentations/AI-Powered-Digital-Forensics.pptx)
- [Captures d'écran](assets/screenshots/)

## Technologies

- Windows Event Logs (EVTX)
- PowerShell
- WMI
- Ollama
- Qwen 2.5 3B
- Llama 3.2 3B
- Python
- Hayabusa
- GitHub Pages

## Méthodologie

Le projet suit un parcours expérimental :

1. Simulation contrôlée d'une activité offensive.
2. Production et collecte des traces numériques.
3. Analyse des mêmes éléments par Qwen et Llama.
4. Analyse humaine indépendante.
5. Comparaison des observations, interprétations, erreurs et limites.

## Environnement

Les investigations IA nécessitent une installation locale d'Ollama et des modèles correspondants. Les commandes et prompts reproductibles sont documentés dans `02-investigation-ia/`.

Les terminaux interactifs du site sont des simulations pédagogiques. Ils ne remplacent pas un environnement réel d'analyse forensique.

## Avertissement

Projet strictement pédagogique. Les simulations doivent être utilisées dans un environnement autorisé et isolé. Les résultats générés par les modèles IA doivent être vérifiés à partir des preuves originales.

---
**Projet académique – AI-Powered Digital Forensics**
