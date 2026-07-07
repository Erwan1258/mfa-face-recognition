# 🔐 MFA Face Recognition

Application web Flask d'authentification multifactorielle (MFA) combinant **mot de passe** et **reconnaissance faciale**. La connexion se déroule en deux étapes : vérification du mot de passe, puis vérification du visage capturé via la webcam.

## Fonctionnalités

- **Inscription** avec nom d'utilisateur, email, mot de passe et capture faciale (webcam)
- **Connexion en deux étapes** :
  1. Vérification du mot de passe
  2. Vérification faciale (capture webcam comparée à l'encodage enregistré via [`face_recognition`](https://github.com/ageitgey/face_recognition))
- **Verrouillage de compte** après plusieurs tentatives échouées (protection brute-force)
- **Journal des connexions** (succès/échecs, IP, user-agent, étape d'échec)
- **Espace administrateur** : consultation des logs, gestion des utilisateurs
- **Mots de passe hashés** avec Bcrypt, règles de complexité imposées à l'inscription
- Affichage/masquage du mot de passe pendant la saisie

## Stack technique

- [Flask](https://flask.palletsprojects.com/) + Flask-SQLAlchemy (SQLite)
- Flask-Login (gestion de session) / Flask-Bcrypt (hash des mots de passe)
- [face-recognition](https://github.com/ageitgey/face_recognition) + OpenCV + Pillow pour la biométrie faciale
- Bootstrap 5 côté front

## Installation

```bash
git clone https://github.com/Erwan1258/mfa-face-recognition.git
cd mfa-face-recognition
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

> `face-recognition` s'appuie sur `dlib`, qui nécessite CMake et un compilateur C++ installés sur la machine.

## Lancer l'application

```bash
python app.py
```

L'application démarre sur `http://localhost:5000` (le port 5000 peut être occupé par le service AirPlay sur macOS — adaptez le port dans `app.py` si besoin).

Au premier lancement, un compte administrateur est créé automatiquement :

- **Utilisateur** : `admin`
- **Mot de passe** : `Admin123!`

⚠️ Pensez à changer ce mot de passe et la `SECRET_KEY` avant tout déploiement en production.

## Structure du projet

```
app.py              # Application Flask (routes, modèles, logique MFA)
templates/           # Vues Jinja2 (login, register, dashboard, logs admin)
static/              # CSS / JS (dont la gestion de la webcam)
uploads/             # Photos de profil capturées (ignoré par git)
instance/            # Base de données SQLite (ignorée par git)
```

## Sécurité

- Mots de passe hashés (Bcrypt), jamais stockés en clair
- Verrouillage temporaire du compte après échecs répétés
- Jeton à usage unique et à expiration courte entre les deux étapes d'authentification
- Consentement explicite requis pour la collecte des données biométriques
