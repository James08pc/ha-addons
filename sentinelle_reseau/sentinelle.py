"""Sentinelle réseau : analyse passive du trafic vu par Home Assistant."""
import base64
from binascii import Error as binascii_error
import ipaddress
import json
import os
import re
import signal
import socket
import struct
import subprocess
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DATA = os.environ.get("SENTINELLE_DATA", "/data")
PORT = 8973
GRAVITES = {"moyenne": 1, "elevee": 2, "critique": 3, "aucune": 9}
APPRENTISSAGE = 3600  # les appareils vus pendant la première heure sont considérés connus
MAX_APPAREILS, MAX_ALERTES, MAX_DOMAINES = 1000, 500, 200
SEUIL_SCAN, FENETRE_SCAN = 20, 60
MAX_NOTIFS_HEURE = 10

PORTS_RISQUE = {
    21: ("FTP", "moyenne"), 23: ("Telnet", "elevee"),
    2375: ("Docker sans protection", "critique"), 3389: ("Bureau à distance", "moyenne"),
    5555: ("Débogage Android (ADB)", "elevee"), 5900: ("VNC", "moyenne"),
    6379: ("Redis", "elevee"), 9200: ("Elasticsearch", "elevee"), 27017: ("MongoDB", "elevee"),
}
# Usage habituel des ports exposés ; ceux de EXPOSE_ELEVE ne devraient pas l'être sans raison
SERVICES = {
    22: "accès SSH", 80: "site web non chiffré", 443: "site web chiffré (HTTPS)", 445: "partage de fichiers Windows",
    1883: "MQTT non chiffré", 1884: "MQTT non chiffré", 5027: "traceur GPS (Traccar)", 8123: "Home Assistant",
    8883: "MQTT chiffré", 8884: "MQTT chiffré", **{p: n for p, (n, _) in PORTS_RISQUE.items()},
}
EXPOSE_ELEVE = {22, 445, 1883, 1884}
MAX_SOURCES = 50
LISTES = {
    "domaines": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt",
    "botnets": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    "reseaux": "https://www.spamhaus.org/drop/drop_v4.json",
}

# Le noyau ne remonte que ces paquets : ARP, DNS, DHCP, ouvertures de connexion TCP
# et débuts de messages non chiffrés pouvant contenir un mot de passe.
# shortcut: IPv4 seulement, à étendre si le réseau local utilise l'IPv6 vers Internet.
_D = "tcp[((tcp[12]&0xf0)>>2):4]"
FILTRE = (
    "arp or udp dst port 53 or udp dst port 67 or tcp[tcpflags]&(tcp-syn|tcp-ack)=tcp-syn"
    f" or {_D}=0x47455420 or {_D}=0x504f5354 or {_D}=0x50555420"
    f" or ((tcp dst port 21 or tcp dst port 110) and {_D}=0x50415353)"
    " or (tcp dst port 1883 and tcp[((tcp[12]&0xf0)>>2):1]=0x10)"
)


# Noms que Home Assistant connaît déjà : [adresse MAC ou page web de l'appareil, nom]
MODELE_NOMS = """{% set ns = namespace(r=[]) %}
{% for d in states | map(attribute='entity_id') | map('device_id') | reject('none') | unique %}
{% set nom = device_attr(d, 'name_by_user') or device_attr(d, 'name') %}
{% for c in device_attr(d, 'connections') or [] if c[0] == 'mac' %}{% set ns.r = ns.r + [[c[1], nom]] %}{% endfor %}
{% set ns.r = ns.r + [[device_attr(d, 'configuration_url') | string, nom]] %}
{% endfor %}{{ ns.r | to_json }}"""


def lire_noms(liste):
    """{mac ou ip: nom} ; une adresse web n'est gardée que si elle contient une IP."""
    noms = {}
    for cle, nom in liste:
        m = re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", str(cle).lower()) \
            or re.search(r"(?<=//)\d+\.\d+\.\d+\.\d+", str(cle))
        nom = nom_affichable(nom)
        if m and nom:
            noms.setdefault(m[0], nom)
    return noms


def nom_affichable(texte):
    return re.sub(r"[^\w .'()-]", "", str(texte or ""))[:60].strip()


def nom_sur(texte):
    """Les noms viennent du réseau : on ne garde que des caractères inoffensifs."""
    return re.sub(r"[^A-Za-z0-9._-]", "", texte)[:253]


def mac_texte(b):
    return ":".join(f"{x:02x}" for x in b)


def lire_dns(d):
    """Nom demandé dans une requête DNS, ou None."""
    if len(d) < 17 or d[2] & 0x80 or struct.unpack("!H", d[4:6])[0] != 1:
        return None
    i, parts = 12, []
    while i < len(d) and d[i]:
        n = d[i]
        if n > 63 or i + 1 + n > len(d):
            return None
        parts.append(d[i + 1:i + 1 + n].decode("ascii", "replace"))
        i += 1 + n
    return nom_sur(".".join(parts)).lower() or None


def lire_dhcp(d):
    """(mac, nom d'hôte) d'une demande DHCP, ou None."""
    if len(d) < 241 or d[0] != 1 or d[236:240] != b"\x63\x82\x53\x63":
        return None
    i = 240
    while i + 1 < len(d) and d[i] != 255:
        if d[i] == 0:
            i += 1
            continue
        n = d[i + 1]
        if d[i] == 12:
            return mac_texte(d[28:34]), nom_sur(d[i + 2:i + 2 + n].decode("ascii", "replace"))[:63]
        i += 2 + n
    return None


def nom_utilisateur(texte):
    """Garde un identifiant lisible (@ et . autorisés pour les e-mails), jamais un mot de passe."""
    return re.sub(r"[^\w.@+-]", "", str(texte or ""))[:64]


def utilisateur_http(d):
    """Identifiant d'une requête HTTP, sans jamais toucher au mot de passe qui le suit."""
    m = re.search(rb"\r\nauthorization: basic ([A-Za-z0-9+/=]+)", d, re.I)
    if m:
        try:  # base64 "utilisateur:motdepasse" -> on ne garde que la partie avant ':'
            return nom_utilisateur(base64.b64decode(m[1], validate=True).split(b":", 1)[0].decode("latin1"))
        except (ValueError, binascii_error):
            return ""
    m = re.search(rb"[?&\r\n\"](?:user|username|login|email|utilisateur|identifiant)\"?\s*[=:]\s*\"?([^&\"\r\n]{1,64})", d, re.I)
    return nom_utilisateur(m[1].decode("latin1")) if m else ""


def identifiant_en_clair(dport, d):
    """(protocole, identifiant) si le message transporte un mot de passe non chiffré, sinon None.
    Le mot de passe lui-même n'est jamais lu ni renvoyé."""
    if dport in (21, 110) and d[:5].upper() == b"PASS ":
        return ("FTP" if dport == 21 else "POP3"), ""  # l'identifiant est dans un paquet USER précédent
    if dport == 1883 and d[:1] == b"\x10":
        i = 1
        while i < min(5, len(d)) and d[i] & 0x80:
            i += 1
        i += 1
        if len(d) < i + 2:
            return None
        i += 2 + struct.unpack("!H", d[i:i + 2])[0] + 1
        return ("MQTT", "") if i < len(d) and d[i] & 0x40 else None
    if d[:4] in (b"GET ", b"POST", b"PUT "):
        bas = d.lower()
        if b"\r\nauthorization: basic " in bas or re.search(
                rb"[?&\r\n\"](password|passwd|pwd|mot_de_passe)\"?\s*[=:]", bas):
            return "HTTP", utilisateur_http(d)
    return None


class Menaces:
    def __init__(self):
        self.domaines, self.ips, self.reseaux, self.maj = set(), set(), {}, {}

    def charger(self, nom, texte):
        lignes = [x.strip() for x in texte.splitlines() if x.strip() and x[0] not in "#;"]
        if nom == "domaines":
            v = {x.lower() for x in lignes if re.fullmatch(r"[A-Za-z0-9._-]+\.[A-Za-z0-9-]+", x)}
        elif nom == "botnets":
            v = {str(ipaddress.IPv4Address(x)) for x in lignes}
        else:
            v = {}
            for x in lignes:
                c = json.loads(x).get("cidr")
                if c:
                    r = ipaddress.IPv4Network(c)
                    v.setdefault(r.prefixlen, set()).add(int(r.network_address))
        if not v:
            raise ValueError("liste vide")
        setattr(self, {"domaines": "domaines", "botnets": "ips", "reseaux": "reseaux"}[nom], v)

    def domaine(self, d):
        p = d.split(".")
        return any(".".join(p[i:]) in self.domaines for i in range(len(p) - 1))

    def ip(self, ip):
        if ip in self.ips:
            return True
        n = int(ipaddress.IPv4Address(ip))
        return any((n >> (32 - k) << (32 - k)) in s for k, s in self.reseaux.items())

    def actualiser(self):
        for nom, url in LISTES.items():
            cache = os.path.join(DATA, f"liste_{nom}")
            try:
                if not os.path.exists(cache) or time.time() - os.path.getmtime(cache) > 43200:
                    req = urllib.request.Request(url, headers={"User-Agent": "sentinelle-reseau"})
                    with urllib.request.urlopen(req, timeout=60) as r:
                        texte = r.read(40_000_000).decode("utf-8", "replace")
                    self.charger(nom, texte)
                    with open(cache + ".tmp", "w") as f:
                        f.write(texte)
                    os.replace(cache + ".tmp", cache)
                elif nom not in self.maj:
                    with open(cache) as f:
                        self.charger(nom, f.read())
                self.maj[nom] = os.path.getmtime(cache)
            except Exception as e:  # on garde l'ancienne liste
                print(f"Liste {nom} non mise à jour : {e}")
                if nom not in self.maj and os.path.exists(cache):
                    try:
                        with open(cache) as f:
                            self.charger(nom, f.read())
                        self.maj[nom] = os.path.getmtime(cache)
                    except Exception as e2:
                        print(f"Copie locale de {nom} illisible : {e2}")


class Moteur:
    def __init__(self, options):
        self.opt, self.menaces, self.verrou = options, Menaces(), threading.RLock()
        self.debut, self.appareils, self.alertes = time.time(), {}, {}
        self.passerelle_mac = {}
        self.par_ip, self.arp, self.scans = {}, {}, {}
        self.ip_locales, self.mac_locales, self.sous_reseaux, self.passerelle = set(), set(), [], None
        self.captures, self.paquets, self.a_notifier, self.notifs = {}, 0, [], []
        self.derniere_verif = 0
        self.fichier = os.path.join(DATA, "etat.json")
        if os.path.exists(self.fichier):
            try:
                with open(self.fichier) as f:
                    e = json.load(f)
                self.debut, self.alertes = e["debut"], e["alertes"]
                self.appareils, self.passerelle_mac = e["appareils"], e["passerelle_mac"]
                self.derniere_verif = e["derniere_verif"]
            except (ValueError, KeyError) as err:
                os.replace(self.fichier, self.fichier + ".illisible")
                print(f"État illisible, mis de côté : {err}")
        for a in self.appareils.values():
            a["domaines"], a["destinations"], a["connexions"] = {}, {}, 0
            self.par_ip[a["ip"]] = a["mac"]

    def sauver(self):
        with self.verrou:
            # Les sites consultés ne sont jamais écrits sur le disque.
            app = {m: {k: v for k, v in a.items() if k not in ("domaines", "destinations", "connexions")}
                   for m, a in self.appareils.items()}
            texte = json.dumps({"debut": self.debut, "alertes": self.alertes, "appareils": app,
                                "passerelle_mac": self.passerelle_mac, "derniere_verif": self.derniere_verif})
            with open(self.fichier + ".tmp", "w") as f:
                f.write(texte)
            os.replace(self.fichier + ".tmp", self.fichier)

    def reseau_local(self):
        """Relève les adresses de Home Assistant et de la passerelle Internet."""
        ips, macs, nets = set(), set(), []
        for i in json.loads(subprocess.check_output(["ip", "-j", "addr"])):
            if i.get("address"):
                macs.add(i["address"])
            for a in i.get("addr_info", []):
                if a["family"] == "inet":
                    ips.add(a["local"])
                    if os.path.exists(f"/sys/class/net/{i['ifname']}/device"):
                        nets.append(ipaddress.ip_network(f"{a['local']}/{a['prefixlen']}", strict=False))
        routes = json.loads(subprocess.check_output(["ip", "-j", "-4", "route", "show", "default"]))
        with self.verrou:
            self.ip_locales, self.mac_locales, self.sous_reseaux = ips, macs, nets
            self.passerelle = routes[0].get("gateway") if routes else None

    def nom(self, ip):
        a = self.appareils.get(self.par_ip.get(ip))
        n = a and (a["surnom"] or a.get("nom_ha") or a["nom"])
        return f"{n} ({ip})" if n else f"Home Assistant ({ip})" if ip in self.ip_locales else ip

    def alerte(self, cle, gravite, titre, detail, conseil):
        t = time.time()
        a = self.alertes.get(cle)
        if a:
            aggravee = GRAVITES[gravite] > GRAVITES[a["gravite"]]
            a.update(gravite=gravite, titre=titre, detail=detail, conseil=conseil, derniere=t, nombre=a["nombre"] + 1)
            if aggravee and not a["ignoree"]:
                self.prevenir(cle, a)
            return a.setdefault("infos", {})
        if len(self.alertes) >= MAX_ALERTES:
            del self.alertes[min(self.alertes, key=lambda k: self.alertes[k]["derniere"])]
        self.alertes[cle] = {"gravite": gravite, "titre": titre, "detail": detail, "conseil": conseil,
                             "premiere": t, "derniere": t, "nombre": 1, "ignoree": False, "infos": {}}
        self.prevenir(cle, self.alertes[cle])
        return self.alertes[cle]["infos"]

    def reinitialiser(self):
        """Efface toutes les alertes, ignorées comprises : ce qui existe encore sera de nouveau signalé."""
        with self.verrou:
            cles = list(self.alertes)
            self.alertes.clear()
            self.a_notifier, self.notifs = [], []
            self.derniere_verif = 0  # relance la vérification des ports, sinon attente d'un jour
            self.sauver()
        return cles

    def effacer_notifications(self, cles):
        for cle in cles:
            try:
                self.appeler_ha("services/persistent_notification/dismiss",
                                {"notification_id": "sentinelle_" + re.sub(r"\W", "_", cle)})
            except OSError as e:
                print(f"Notification non effacée : {e}")
        self.publier()

    def prevenir(self, cle, a):
        t, gravite, titre = time.time(), a["gravite"], a["titre"]
        print(f"ALERTE [{gravite}] {titre} : {a['detail']}")
        self.notifs = [x for x in self.notifs if t - x < 3600]
        if GRAVITES[gravite] >= GRAVITES[self.opt.get("gravite_notification", "elevee")] \
                and len(self.notifs) < MAX_NOTIFS_HEURE:
            self.notifs.append(t)
            self.a_notifier.append((cle, titre, f"{a['detail']}\n\n{a['conseil']}"))

    def appareil(self, mac, ip=None, nom=None):
        if mac in self.mac_locales or int(mac[:2], 16) & 1:
            return
        t, a = time.time(), self.appareils.get(mac)
        if not a:
            if len(self.appareils) >= MAX_APPAREILS:
                return
            a = self.appareils[mac] = {"mac": mac, "ip": ip or "", "nom": nom or "", "surnom": "", "premiere": t,
                                       "derniere": t, "ports": [], "domaines": {}, "destinations": {}, "connexions": 0}
            if t - self.debut > APPRENTISSAGE:
                alea = " Son adresse est aléatoire : c'est souvent un téléphone." if int(mac[:2], 16) & 2 else ""
                self.alerte(f"nouveau:{mac}", "moyenne", "Nouvel appareil sur le réseau",
                            f"{nom or 'Appareil inconnu'} {ip or ''} [{mac}].{alea}",
                            "Si vous ne le reconnaissez pas, changez le mot de passe Wi-Fi.")
        a["derniere"] = t
        if nom:
            a["nom"] = nom
        if ip:
            a["ip"] = ip
            self.par_ip[ip] = mac

    def voir_arp(self, mac, ip):
        if mac in self.mac_locales or ip in self.ip_locales:
            return
        adr = ipaddress.IPv4Address(ip)
        if not any(adr in r for r in self.sous_reseaux):
            return
        t = time.time()
        if ip == self.passerelle:
            connu = self.passerelle_mac.setdefault(ip, mac)
            if connu != mac:
                self.alerte(f"passerelle:{ip}:{mac}", "critique", "La box a changé d'identité",
                            f"{ip} répond maintenant avec {mac} au lieu de {connu}.",
                            "Normal si vous venez de changer de box ou de répéteur Wi-Fi. Sinon, un appareil "
                            "intercepte peut-être le trafic : débranchez les appareils inconnus.")
        else:
            actuel, ancien, quand = self.arp.get(ip, (mac, None, 0))
            if mac != actuel:
                if mac == ancien and t - quand < 600:
                    self.alerte(f"arp:{ip}", "elevee", "Deux appareils utilisent la même adresse",
                                f"{ip} alterne entre {actuel} et {mac}.",
                                "Conflit d'adresse IP, répéteur Wi-Fi ou usurpation : vérifiez ces deux appareils.")
                actuel, ancien, quand = mac, actuel, t
            if ip in self.arp or len(self.arp) < 4096:
                self.arp[ip] = (actuel, ancien, quand)
        self.appareil(mac, ip)

    def voir_dns(self, src, domaine):
        if src in self.ip_locales or domaine.endswith(".arpa") or "." not in domaine:
            return
        a = self.appareils.get(self.par_ip.get(src))
        if a:
            d = a["domaines"]
            if domaine in d or len(d) < MAX_DOMAINES:
                d[domaine] = d.get(domaine, 0) + 1
        if self.menaces.domaine(domaine):
            self.alerte(f"domaine:{src}:{domaine}", "elevee", "Site dangereux demandé",
                        f"{self.nom(src)} a cherché à joindre {domaine}, classé dangereux "
                        "(virus, hameçonnage ou arnaque).",
                        "AdGuard l'a peut-être bloqué. Analysez cet appareil avec un antivirus si cela se répète.")

    def voir_connexion(self, src, dst, port):
        s, d = ipaddress.IPv4Address(src), ipaddress.IPv4Address(dst)
        if s.is_global and d.is_private:
            service = f" ({SERVICES[port]})" if port in SERVICES else ""
            infos = self.alerte(
                f"expose:{dst}:{port}",
                "critique" if port in PORTS_RISQUE else "elevee" if port in EXPOSE_ELEVE else "moyenne",
                "Service accessible depuis Internet",
                f"{self.nom(dst)} reçoit des tentatives de connexion d'Internet sur le port {port}{service}.",
                "Si ce n'est pas voulu, supprimez la redirection de port dans la box.")
            sources = infos.setdefault("sources", {})
            if src not in sources and len(sources) >= MAX_SOURCES:
                del sources[min(sources, key=lambda k: sources[k]["derniere"])]
            x = sources.setdefault(src, {"nombre": 0, "nom": None})
            x.update(nombre=x["nombre"] + 1, derniere=time.time(), dangereuse=self.menaces.ip(src))
        elif s.is_private and d.is_global:
            a = self.appareils.get(self.par_ip.get(src))
            if a:
                a["connexions"] += 1
                d, c = a["destinations"], f"{dst}:{port}"
                if c in d or len(d) < MAX_DOMAINES:
                    d[c] = d.get(c, 0) + 1
            if self.menaces.ip(dst):
                self.alerte(f"ip:{src}:{dst}", "critique", "Connexion vers un serveur malveillant",
                            f"{self.nom(src)} s'est connecté à {dst} (port {port}), présent dans une liste "
                            "de serveurs pirates.",
                            "Isolez cet appareil du réseau, puis mettez-le à jour ou réinitialisez-le.")
        elif s.is_private and d.is_private and src not in self.ip_locales:
            t = time.time()
            debut, cibles = self.scans.get(src, (t, None))
            if cibles is None or t - debut > FENETRE_SCAN:
                debut, cibles = t, set()
                if len(self.scans) > 2000:
                    self.scans.clear()
            cibles.add((dst, port))
            self.scans[src] = (debut, cibles)
            if len(cibles) == SEUIL_SCAN:
                infos = self.alerte(f"scan:{src}", "elevee", "Un appareil explore le réseau",
                            f"{self.nom(src)} a essayé {SEUIL_SCAN} services différents en moins d'une minute.",
                            "Normal avec une application d'analyse réseau. Sinon, l'appareil est peut-être infecté.")
                infos["cibles"] = sorted(f"{i}:{p}" for i, p in cibles)

    def paquet(self, p):
        """Analyse une trame Ethernet. Les données réseau sont hostiles : tout est borné."""
        if len(p) < 34:
            return
        with self.verrou:
            self.paquets += 1
            typ = p[12:14]
            if typ == b"\x08\x06":
                if len(p) >= 42 and p[14:20] == b"\x00\x01\x08\x00\x06\x04" and p[28:32] != b"\0\0\0\0":
                    self.voir_arp(mac_texte(p[22:28]), socket.inet_ntoa(p[28:32]))
                return
            if typ != b"\x08\x00":
                return
            t = 14 + (p[14] & 15) * 4
            src, dst, proto = socket.inet_ntoa(p[26:30]), socket.inet_ntoa(p[30:34]), p[23]
            if proto == 17 and len(p) >= t + 8:
                dport = struct.unpack("!H", p[t + 2:t + 4])[0]
                if dport == 53:
                    d = lire_dns(p[t + 8:])
                    if d:
                        self.voir_dns(src, d)
                elif dport == 67:
                    r = lire_dhcp(p[t + 8:])
                    if r and r[1]:
                        self.appareil(r[0], None, r[1])
            elif proto == 6 and len(p) >= t + 20:
                dport = struct.unpack("!H", p[t + 2:t + 4])[0]
                if p[t + 13] & 0x12 == 2:
                    self.voir_connexion(src, dst, dport)
                    return
                clair = identifiant_en_clair(dport, p[t + (p[t + 12] >> 4) * 4:])
                if clair:
                    protocole, utilisateur = clair
                    ext = ipaddress.IPv4Address(dst).is_global
                    compte = f" avec l'identifiant « {utilisateur} »" if utilisateur else ""
                    infos = self.alerte(f"clair:{src}:{dst}:{dport}", "critique" if ext else "moyenne",
                                        "Mot de passe envoyé sans chiffrement",
                                        f"{self.nom(src)} envoie un mot de passe en {protocole} non chiffré"
                                        f"{compte} à {self.nom(dst)} (port {dport}){', sur Internet' if ext else ''}.",
                                        "Activez la version sécurisée (HTTPS, MQTT avec TLS, FTPS)"
                                        + (" et changez ce mot de passe." if ext else " si l'appareil le permet."))
                    infos.update(protocole=protocole, cible=self.nom(dst), port=dport, internet=ext)
                    if utilisateur:
                        infos["utilisateur"] = utilisateur

    def capturer(self, iface):
        while True:
            err = ""
            try:
                p = subprocess.Popen(["tcpdump", "-i", iface, "-n", "-U", "--immediate-mode", "-s", "1600",
                                      "-w", "-", FILTRE], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                threading.Thread(target=self._stderr, args=(iface, p), daemon=True).start()
                entete = p.stdout.read(24)
                if len(entete) == 24:
                    ordre = "<" if entete[:4] == b"\xd4\xc3\xb2\xa1" else ">"
                    if struct.unpack(ordre + "I", entete[20:24])[0] & 0xffff != 1:
                        err = "type de carte non pris en charge"
                    else:
                        self.captures[iface] = "active"
                        while len(h := p.stdout.read(16)) == 16:
                            trame = p.stdout.read(struct.unpack(ordre + "4I", h)[2])
                            try:
                                self.paquet(trame)
                            except (ValueError, IndexError, struct.error):
                                pass  # paquet malformé
                p.kill()
                p.wait()
            except Exception as e:
                err = str(e)
            self.captures[iface] = "arrêtée" + (f" : {err}" if err else "")
            time.sleep(30)

    @staticmethod
    def _stderr(iface, p):
        for ligne in p.stderr:
            print(f"tcpdump {iface} : {ligne.decode(errors='replace').strip()}")

    def verifier_ports(self):
        with self.verrou:
            cibles = [(a["mac"], a["ip"]) for a in self.appareils.values()
                      if a["ip"] and time.time() - a["derniere"] < 86400 and a["ip"] not in self.ip_locales
                      and any(ipaddress.IPv4Address(a["ip"]) in r for r in self.sous_reseaux)]

        def ouvert(c):
            try:
                with socket.create_connection((c[1], c[2]), 1.5):
                    return c
            except OSError:
                return None

        with ThreadPoolExecutor(16) as ex:
            res = [r for r in ex.map(ouvert, [(m, i, p) for m, i in cibles for p in PORTS_RISQUE]) if r]
        with self.verrou:
            for mac, _ in cibles:
                self.appareils[mac]["ports"] = [p for m, _, p in res if m == mac]
            for mac, ip, port in res:
                service, g = PORTS_RISQUE[port]
                self.alerte(f"port:{mac}:{port}", g, "Service à risque ouvert",
                            f"{self.nom(ip)} accepte les connexions {service} (port {port}).",
                            "Désactivez ce service dans les réglages de l'appareil si vous ne l'utilisez pas.")
            self.derniere_verif = time.time()

    def enqueter(self):
        """Complète les alertes d'exposition : le service répond-il, à qui sont les adresses ?"""
        with self.verrou:
            exposes = [(c, a.setdefault("infos", {})) for c, a in self.alertes.items() if c.startswith("expose:")]
            tests = [(c, i) for c, i in exposes if time.time() - i.get("teste", 0) > 3600]
            anonymes = [(ip, x) for _, i in exposes for ip, x in i.get("sources", {}).items() if x["nom"] is None]
        for cle, infos in tests:
            _, ip, port = cle.split(":")
            try:
                with socket.create_connection((ip, int(port)), 1.5):
                    ok = True
            except OSError:
                ok = False
            with self.verrou:
                infos.update(repond=ok, teste=time.time())
        # shortcut: 5 noms par minute, à augmenter si beaucoup d'adresses restent sans nom
        for ip, x in anonymes[-5:]:
            try:
                nom = nom_sur(socket.gethostbyaddr(ip)[0])
            except OSError:
                nom = ""
            with self.verrou:
                x["nom"] = nom

    def etat(self):
        with self.verrou:
            return {
                "captures": dict(self.captures), "paquets": self.paquets,
                "apprentissage": max(0, int(APPRENTISSAGE - (time.time() - self.debut))),
                "derniere_verif": self.derniere_verif,
                "listes": {n: self.menaces.maj.get(n) for n in LISTES},
                "alertes": [{"cle": k, **a} for k, a in self.alertes.items()],
                "appareils": [{**a, **{c: sorted(a[c].items(), key=lambda x: -x[1])[:30]
                                       for c in ("domaines", "destinations")}}
                              for a in self.appareils.values()],
            }

    def appeler_ha(self, chemin, corps):
        jeton = os.environ.get("SUPERVISOR_TOKEN")
        if not jeton:
            return
        req = urllib.request.Request(f"http://supervisor/core/api/{chemin}", json.dumps(corps).encode(),
                                     {"Authorization": f"Bearer {jeton}", "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.read()

    def nommer(self):
        noms = lire_noms(json.loads(self.appeler_ha("template", {"template": MODELE_NOMS}) or "[]"))
        with self.verrou:
            for a in self.appareils.values():
                a["nom_ha"] = noms.get(a["mac"]) or noms.get(a["ip"]) or ""

    def publier(self):
        with self.verrou:
            envois, self.a_notifier = self.a_notifier, []
            actives = [a for a in self.alertes.values() if not a["ignoree"]]
            nb = len(self.appareils)
            capt = dict(self.captures)
        for cle, titre, texte in envois:
            try:
                self.appeler_ha("services/persistent_notification/create",
                                {"title": f"Sentinelle : {titre}", "message": texte,
                                 "notification_id": "sentinelle_" + re.sub(r"\W", "_", cle)})
                if self.opt.get("service_notification"):
                    self.appeler_ha("services/" + self.opt["service_notification"].replace(".", "/"),
                                    {"title": f"Sentinelle : {titre}", "message": texte})
            except OSError as e:
                print(f"Notification non envoyée : {e}")
        try:
            self.appeler_ha("states/sensor.sentinelle_alertes", {"state": len(actives), "attributes": {
                "friendly_name": "Sentinelle alertes", "icon": "mdi:shield-alert", "unit_of_measurement": "alertes",
                **{g: sum(a["gravite"] == g for a in actives) for g in ("critique", "elevee", "moyenne")},
                "captures": capt}})
            self.appeler_ha("states/sensor.sentinelle_appareils", {"state": nb, "attributes": {
                "friendly_name": "Sentinelle appareils", "icon": "mdi:lan", "unit_of_measurement": "appareils"}})
        except OSError as e:
            print(f"Home Assistant injoignable : {e}")

    def boucle(self):
        prochaine_liste = prochains_noms = 0
        while True:
            for nom, f in (("réseau", self.reseau_local), ("enquête", self.enqueter), ("publication", self.publier), ("sauvegarde", self.sauver)):
                try:
                    f()
                except Exception as e:
                    print(f"Erreur {nom} : {e}")
            if time.time() > prochains_noms:
                prochains_noms = time.time() + 600
                try:
                    self.nommer()
                except Exception as e:
                    print(f"Noms des appareils non récupérés : {e}")
            if time.time() > prochaine_liste:
                self.menaces.actualiser()
                prochaine_liste = time.time() + 3600
            # 10 min après le démarrage au plus tôt, le temps de repérer les appareils
            if self.opt.get("verification_ports") and time.time() - max(self.derniere_verif + 85800, DEMARRAGE) > 600:
                try:
                    self.verifier_ports()
                except Exception as e:
                    print(f"Erreur vérification des ports : {e}")
            time.sleep(60)


DEMARRAGE = time.time()


def serveur(moteur, adresse, client):
    page = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html"), "rb").read()

    class H(BaseHTTPRequestHandler):
        timeout = 30

        def repondre(self, code, corps, typ="application/json"):
            self.send_response(code)
            for k, v in (("Content-Type", typ + "; charset=utf-8"), ("Content-Length", str(len(corps))),
                         ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff")):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(corps)

        def autorise(self):
            # Seul Home Assistant (ingress) a le droit d'entrer : il a déjà vérifié la connexion.
            if self.client_address[0] == client:
                return True
            self.repondre(403, b"{}")
            return False

        def do_GET(self):
            if not self.autorise():
                return
            if self.path.split("?")[0].strip("/") == "":
                self.repondre(200, page, "text/html")
            elif self.path == "/api/etat":
                self.repondre(200, json.dumps(moteur.etat()).encode())
            else:
                self.repondre(404, b"{}")

        def do_POST(self):
            if not self.autorise():
                return
            try:
                n = int(self.headers.get("Content-Length", 0))
                if not 0 < n < 10000 or self.headers.get("Content-Type") != "application/json":
                    raise ValueError
                d = json.loads(self.rfile.read(n))
                if self.path == "/api/reinitialiser":
                    cles = moteur.reinitialiser()
                    self.repondre(200, b"{}")
                    moteur.effacer_notifications(cles)
                    return
                with moteur.verrou:
                    if self.path == "/api/alerte":
                        moteur.alertes[d["cle"]]["ignoree"] = bool(d["ignoree"])
                    elif self.path == "/api/appareil":
                        moteur.appareils[d["mac"]]["surnom"] = nom_affichable(d["surnom"])
                    else:
                        raise ValueError
                    moteur.sauver()
            except (ValueError, KeyError, TypeError):
                self.repondre(400, b"{}")
                return
            self.repondre(200, b"{}")

        def log_message(self, *a):
            pass

    return ThreadingHTTPServer((adresse, PORT), H)


def main():
    with open(os.path.join(DATA, "options.json")) as f:
        options = json.load(f)
    m = Moteur(options)
    m.reseau_local()
    ifaces = options.get("interfaces") or [
        i for i in sorted(os.listdir("/sys/class/net")) if os.path.exists(f"/sys/class/net/{i}/device")]
    print(f"Écoute sur : {', '.join(ifaces) or 'aucune carte trouvée'}")
    for i in ifaces:
        m.captures[i] = "démarrage"
        threading.Thread(target=m.capturer, args=(i,), daemon=True).start()
    threading.Thread(target=m.boucle, daemon=True).start()

    def arret(*_):
        m.sauver()
        os._exit(0)
    signal.signal(signal.SIGTERM, arret)
    signal.signal(signal.SIGINT, arret)
    serveur(m, os.environ.get("SENTINELLE_ADRESSE", "172.30.32.1"),
            os.environ.get("SENTINELLE_CLIENT", "172.30.32.2")).serve_forever()


if __name__ == "__main__":
    main()
