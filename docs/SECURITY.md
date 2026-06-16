# Pratiques de Sécurité — Proton Mac Diagnostic Tool

## Principes de sécurité

1. **Aucune transmission réseau** : L'outil ne communique jamais avec des
   serveurs externes. Tout reste local.
2. **Lecture seule** : Aucun fichier système n'est modifié.
3. **Chiffrement** : Les rapports peuvent être chiffrés avec AES-256.
4. **Authentification** : Code d'accès SHA-256 avec 3 essais maximum.
5. **Nettoyage** : Les fichiers temporaires sont supprimés après génération.
6. **Audit trail** : Journal complet des opérations dans le rapport.

## Responsabilités de l'utilisateur

- L'utilisateur doit être le propriétaire légitime du Mac ou disposer d'une
  autorisation écrite.
- Les données extraites sont confidentielles et ne doivent pas être partagées
  hors du cadre professionnel habilité.
- Conformité RGPD : les données personnelles doivent être traitées conformément
  au Règlement Général sur la Protection des Données (UE) 2016/679.

## Signalement

En cas de découverte de vulnérabilité : security@proton.me
