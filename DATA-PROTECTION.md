# Données personnelles et accès

Ce document décrit les données et les règles d’accès demandées pour la plateforme Clinique Baobab. Il ne constitue pas une attestation de conformité. Les éléments marqués « à confirmer » doivent être renseignés par la clinique avant l’utilisation de données réelles de patients.

## Données prévues

| Catégorie | Données prévues | Accès prévu |
| --- | --- | --- |
| Compte patient | Nom, adresse e-mail, téléphone | Patient concerné; personnel uniquement si nécessaire au rendez-vous |
| Rendez-vous | Consultation choisie, praticien, créneau, statut, acompte | Patient concerné, praticien assigné; direction pour les opérations et statistiques |
| Dossier médical | Notes rédigées après une consultation | Praticien qui suit le patient uniquement |
| Antécédents médicaux | Allergies, restrictions alimentaires, pathologies, traitements et antécédents pertinents, renseignés dans l’espace patient après accord explicite | Patient concerné; praticien assigné uniquement après accord explicite |
| Consentement | Version du texte accepté, date et heure de l’accord, éventuel retrait | Patient concerné; personnel autorisé selon le besoin opérationnel |
| Journal d’accès médical | Dossier ou antécédents consultés, rendez-vous associé, compte ayant consulté, date et heure; l’espace de protection des données affiche le nom du patient et du praticien pour les ouvertures de dossier | Délégué à la protection des données |
| Paiement | Montant, état et référence de transaction; pas de numéro de carte stocké par la clinique | Patient concerné et direction pour le suivi du paiement |

Les messages de rappel par SMS ou e-mail ne doivent contenir que les informations nécessaires au rappel, jamais une note médicale ni le motif détaillé de consultation.

Le patient peut remplir et confirmer l’exactitude du questionnaire depuis son espace patient, puis télécharger le dossier PDF après enregistrement. Le fichier est généré dans son navigateur; les réponses médicales ne sont pas envoyées à un service tiers pour créer le téléchargement.

## Rôles demandés

- **Patient** : consulte le catalogue public, réserve et annule ses rendez-vous, renseigne ses antécédents médicaux et gère ses accords.
- **Praticien** : gère ses créneaux, consulte ses rendez-vous et dossiers assignés, et rédige les notes de consultation.
- **Directrice** : attribue les rôles du personnel et consulte les indicateurs opérationnels; elle ne consulte pas les dossiers médicaux.
- **Délégué à la protection des données** : consulte le journal des accès médicaux et les informations de gouvernance; il ne consulte pas le contenu des dossiers.

Les rôles du personnel ne doivent jamais être sélectionnables lors de l’inscription publique. Le premier compte de direction doit être initialisé de façon administrative et sécurisée.

## Conservation et hébergement — à confirmer avant mise en production

- **Durée de conservation** des comptes, rendez-vous, dossiers médicaux, consentements et journaux : à définir par la clinique avec son délégué et selon les obligations applicables.
- **Pays/région d’hébergement** : non déterminable à partir du dépôt. Vérifier la région du projet Supabase et documenter aussi les pays où les prestataires de paiement, e-mail et SMS traitent les données.
- **Prestataires de paiement, e-mail et SMS** : pas encore choisis. Leur configuration et leurs conditions de traitement doivent être validées avant l’activation des paiements ou des rappels.

L’accord distinct pour l’utilisation des antécédents médicaux est facultatif et révocable. Son retrait bloque les consultations ultérieures par le praticien; les informations déjà enregistrées ne sont pas automatiquement supprimées.

Ne pas utiliser le système pour des dossiers médicaux réels avant d’avoir confirmé ces éléments, appliqué les règles d’accès en base et vérifié la configuration des prestataires.
