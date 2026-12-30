

\# Installation et configuration de l'environnement IA



\## 1. Présentation



L'investigation assistée par intelligence artificielle repose sur Ollama,

un environnement permettant d'exécuter localement des modèles de langage.



L'objectif est d'analyser les journaux Windows EVTX à l'aide de deux

modèles différents, sans dépendre d'un service d'IA distant.



\## 2. Installation d'Ollama



Téléchargement officiel :

https://ollama.com/download



Vérification de l'installation :



```powershell

ollama --version

```



\## 3. Téléchargement des modèles



Modèle Qwen :



```powershell

ollama pull qwen2.5:3b

```



Modèle Llama :



```powershell

ollama pull llama3.2:3b

```



\## 4. Vérification des modèles



```powershell

ollama list

```



\## 5. Exécution des modèles



Qwen :



```powershell

ollama run qwen2.5:3b

```



Llama :



```powershell

ollama run llama3.2:3b

```



\## 6. Objectif expérimental



Les deux modèles doivent recevoir les mêmes éléments de preuve

et le même prompt d'investigation afin de garantir une comparaison

aussi équitable que possible.



\## 7. Reproductibilité



Les versions exactes des modèles, les paramètres d'exécution,

les prompts et les rapports doivent être conservés dans le dépôt.



