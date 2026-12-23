# Sentinelle réseau

Écoute le trafic qui passe par Home Assistant et signale ce qui semble dangereux. Elle observe et prévient, elle ne bloque rien.

## Ce qui est détecté

- mots de passe envoyés sans chiffrement (HTTP, FTP, POP3, MQTT). Le mot de passe n'est jamais enregistré ;
- appareils qui cherchent à joindre des sites ou serveurs connus comme malveillants ;
- services joignables depuis Internet ;
- services à risque ouverts sur le réseau local (Telnet, FTP, ADB, VNC...), testés une fois par jour ;
- appareils qui explorent le réseau, adresses usurpées, changement d'identité de la box ;
- nouveaux appareils, après une première heure de découverte.

## Ce que Home Assistant peut voir

Un appareil branché sur un réseau ne voit pas les échanges des autres. Sentinelle voit :

- **tout le trafic IPv4** des appareils qui utilisent Home Assistant comme passerelle (application Passerelle 10.0.0.1) ;
- **les sites demandés** par les appareils qui utilisent AdGuard Home sur Home Assistant comme DNS ;
- **la présence** des autres appareils du réseau et leurs échanges avec Home Assistant.

Pour voir tout le reste, il faut un switch avec « port mirroring » relié à une carte réseau de Home Assistant.

Le trafic d'un appareil passant par la passerelle peut apparaître aussi au nom de Home Assistant, car son adresse est traduite à la sortie.

## Limites

- Le contenu chiffré (HTTPS) n'est pas lisible, seules les destinations le sont.
- L'IPv6 n'est pas analysé.
- Un mot de passe envoyé dans un second paquet HTTP peut passer inaperçu.
- Pas de recherche de failles connues (CVE) dans les appareils. L'absence d'alerte ne prouve pas que le réseau est sûr.

## Vie privée

Les sites demandés restent en mémoire et disparaissent au redémarrage, sauf ceux cités dans une alerte. Rien n'est envoyé à l'extérieur : seules les listes de menaces sont téléchargées (HaGeZi, abuse.ch, Spamhaus).

## Onglet Fuites

Regroupe les mots de passe qui circulent en clair, avec l'appareil, le service et l'identifiant utilisé, pour savoir quoi corriger. Le mot de passe lui-même n'est jamais lu, enregistré ni affiché.

## Détails des alertes

Pour un service accessible depuis Internet, Sentinelle note les 50 dernières adresses à l'origine des tentatives, cherche leur nom par le DNS et vérifie chaque heure si le service répond.

## Dans Home Assistant

`sensor.sentinelle_alertes` et `sensor.sentinelle_appareils` sont mis à jour chaque minute et utilisables dans vos automatisations.

## Remettre à zéro

En bas de « À vérifier », « Effacer toutes les alertes » supprime les alertes (ignorées comprises) et relance la vérification des ports. Les appareils et leurs noms sont conservés ; ce qui est toujours présent est de nouveau signalé.
