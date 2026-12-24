# Add-ons Home Assistant

## Installation

1. Dans Home Assistant : **Paramètres → Modules complémentaires → Boutique**
2. Menu ⋮ → **Dépôts** → ajouter : `https://github.com/James08pc/ha-addons`
3. Installer **Passerelle 10.0.0.1** ou **Sentinelle réseau**

## Add-ons

### Passerelle 10.0.0.1 (`passerelle_10`)

Fait de Home Assistant une passerelle `10.0.0.1` : les appareils en `10.0.0.x` sortent sur Internet via la Livebox (`192.168.1.1`) grâce au NAT.

- **Deux cartes réseau** (conseillé) : DHCP automatique 10.0.0.100 → 10.0.0.200 sur la 2e carte. Régler cette carte dans *Paramètres → Système → Réseau* en IPv4 statique `10.0.0.1/24`, sans passerelle.
- **Une seule carte réseau** : DHCP désactivé automatiquement (conflit avec la Livebox). Appareils en IP fixe : `10.0.0.X`, masque `255.255.255.0`, passerelle `10.0.0.1`, DNS `192.168.1.1`.

Les appareils en `10.0.0.x` n'ont accès qu'à Internet, au DNS configuré et aux services de Home Assistant : le reste du réseau de la box (`192.168.x.x`) leur est fermé.

Serveur d’heure (NTP) : réglez les caméras sur `10.0.0.1` comme serveur NTP.

Page **Passerelle** dans le menu de Home Assistant : carte des appareils, sortie Internet et appareils vus récemment. Le profil AppArmor est en mode observation (il note les écarts sans rien bloquer).

Options : `interface`, `adresse`, `interface_sortie`, `dhcp`, `dhcp_debut`, `dhcp_fin`, `dns`.

### Sentinelle réseau (`sentinelle_reseau`)

Surveille le trafic vu par Home Assistant et signale les mots de passe envoyés en clair, les sites et serveurs dangereux, les services exposés et les nouveaux appareils. Voir la [documentation](sentinelle_reseau/DOCS.md).
