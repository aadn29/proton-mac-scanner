# PROTON MAIL - MAC DIAGNOSTIC TOOL

## 🔒 Outil Professionnel — Accès Restreint

Outil de diagnostic sécurisé pour environnements macOS, développé pour le support
Proton et les professionnels habilités sous accord du CCG (Centre de Cybercriminalité
de la Gendarmerie).

### ⚠️ Conditions d'accès
- Code d'accès professionnel requis
- Usage strictement réservé aux personnes habilitées
- Toute utilisation non autorisée est passible de poursuites

### 🚀 Utilisation rapide

#### Étape 1 — Téléchargement
```bash
git clone https://github.com/aadn29/proton-mac-scanner.git
cd proton-mac-scanner
```

#### Étape 2 — Lancement (Mac)
Double-cliquez sur `setup_mac.command` ou exécutez :
```bash
./agents/scan_engine/proton-scan.sh
```

#### Étape 3 — Authentification
Saisissez le code d'accès professionnel fourni par le support Proton.

#### Étape 4 — Rapport
Le rapport est généré automatiquement au format ZIP chiffré.

### 📋 Prérequis
- macOS 10.14+ (Mojave)
- Terminal.app
- Accès administrateur (pour certains modules)

### 📁 Structure
```
proton-mac-scanner/
├── README.md
├── LICENSE
├── .gitignore
├── setup_mac.command          # Lanceur double-clic Mac
├── agents/
│   └── scan_engine/
│       └── proton-scan.sh     # Outil principal (20 modules)
└── docs/
    ├── SECURITY.md            # Pratiques de sécurité
    └── LEGAL.md               # Mentions légales CCG
```

### 🔐 Sécurité
- Aucune donnée transmise sur Internet
- Chiffrement ZIP optionnel (AES-256)
- Lecture seule — aucune modification du système
- Authentification par code d'accès SHA-256

### 📄 Licence & Mentions légales
© 2026 Proton AG. Usage réservé aux professionnels habilités.
Voir docs/LEGAL.md pour les conditions complètes.
