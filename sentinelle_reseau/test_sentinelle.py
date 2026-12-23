"""python3 test_sentinelle.py"""
import json
import os
import socket
import struct
import tempfile
import threading
import time
import urllib.request

os.environ["SENTINELLE_DATA"] = tempfile.mkdtemp()
import sentinelle as s  # noqa: E402
import ipaddress  # noqa: E402

A, B = "02:00:00:00:00:0a", "00:11:22:33:44:55"


def mac(m):
    return bytes.fromhex(m.replace(":", ""))


def arp(m, ip):
    return b"\xff" * 6 + mac(m) + b"\x08\x06\x00\x01\x08\x00\x06\x04\x00\x01" + mac(m) + socket.inet_aton(ip) + bytes(10)


def ip4(src, dst, proto, corps):
    return bytes(12) + b"\x08\x00\x45" + bytes(8) + bytes([proto]) + bytes(2) + socket.inet_aton(src) + socket.inet_aton(dst) + corps


def tcp(src, dst, port, data=b"", drap=0x18):
    return ip4(src, dst, 6, struct.pack("!HHIIBBHHH", 40000, port, 0, 0, 0x50, drap, 0, 0, 0) + data)


def udp(src, dst, port, data):
    return ip4(src, dst, 17, struct.pack("!HHHH", 40000, port, 0, 0) + data)


def dns(nom):
    return struct.pack("!6H", 1, 256, 1, 0, 0, 0) + b"".join(bytes([len(x)]) + x.encode() for x in nom.split(".")) + b"\0\0\1\0\1"


def moteur():
    m = s.Moteur({"gravite_notification": "elevee"})
    m.alertes, m.appareils, m.a_notifier = {}, {}, []
    m.ip_locales, m.mac_locales = {"192.168.1.45"}, {"00:00:00:00:00:01"}
    m.sous_reseaux, m.passerelle = [ipaddress.ip_network("192.168.1.0/24")], "192.168.1.1"
    m.menaces.charger("domaines", "# x\nmechant.example\n")
    m.menaces.charger("botnets", "# x\n162.243.103.246\n")
    m.menaces.charger("reseaux", '{"cidr":"1.10.16.0/20"}\n{"type":"metadata"}\n')
    return m


# Appareils : silencieux pendant l'apprentissage, alerte ensuite
m = moteur()
m.paquet(arp(A, "192.168.1.10"))
assert m.appareils[A]["ip"] == "192.168.1.10" and not m.alertes
m.debut = time.time() - 7200
m.paquet(arp(B, "192.168.1.11"))
m.paquet(arp("00:00:00:00:00:01", "192.168.1.45"))
m.paquet(arp("00:11:22:33:44:99", "8.8.8.8"))
assert list(m.alertes) == [f"nouveau:{B}"] and not m.a_notifier

# Domaines : sous-domaine reconnu, domaine voisin non
m = moteur()
m.paquet(arp(A, "192.168.1.10"))
for d in ("www.bon.example", "pasmechant.example", "a.b.MECHANT.example"):
    m.paquet(udp("192.168.1.10", "192.168.1.45", 53, dns(d)))
assert list(m.alertes) == ["domaine:192.168.1.10:a.b.mechant.example"], m.alertes
assert len(m.appareils[A]["domaines"]) == 3 and len(m.a_notifier) == 1
m.sauver()
assert "bon.example" not in open(m.fichier).read()

# Connexions
m = moteur()
m.paquet(tcp("192.168.1.10", "93.184.216.34", 443, drap=2))
assert not m.alertes
m.paquet(tcp("192.168.1.10", "162.243.103.246", 443, drap=2))
m.paquet(tcp("192.168.1.10", "1.10.31.255", 443, drap=2))
m.paquet(tcp("192.168.1.10", "1.10.32.0", 443, drap=2))
m.paquet(tcp("93.184.216.34", "192.168.1.45", 443, drap=2))
assert sorted(m.alertes) == ["expose:192.168.1.45:443", "ip:192.168.1.10:1.10.31.255", "ip:192.168.1.10:162.243.103.246"]

i = m.alertes["expose:192.168.1.45:443"]["infos"]["sources"]
assert i["93.184.216.34"]["nombre"] == 1 and not i["93.184.216.34"]["dangereuse"]
for n in range(60):
    m.paquet(tcp(f"93.184.217.{n}", "192.168.1.45", 443, drap=2))
m.paquet(tcp("162.243.103.246", "192.168.1.45", 443, drap=2))
assert len(i) == s.MAX_SOURCES and i["162.243.103.246"]["dangereuse"]

# Une alerte d'une ancienne version est complétée, réévaluée et notifiée une seule fois ; ignorée, elle le reste
for ignoree in (False, True):
    m = moteur()
    m.alertes["expose:192.168.1.45:1883"] = {"gravite": "moyenne", "titre": "x", "detail": "x", "conseil": "x",
                                             "premiere": 1, "derniere": 1, "nombre": 3, "ignoree": ignoree}
    for _ in range(2):
        m.paquet(tcp("93.184.216.34", "192.168.1.45", 1883, drap=2))
    a = m.alertes["expose:192.168.1.45:1883"]
    assert (a["gravite"], a["nombre"], a["ignoree"]) == ("elevee", 5, ignoree) and len(m.a_notifier) == (not ignoree)

# Enquête : service qui répond ou non
m = moteur()
s.socket.gethostbyaddr = lambda ip: ("scan<b>.example", [], [])
with socket.create_server(("127.0.0.9", 5027)):
    for p in (5027, 5028):
        m.paquet(tcp("93.184.216.34", "127.0.0.9", p, drap=2))
    m.enqueter()
r = [m.alertes[f"expose:127.0.0.9:{p}"]["infos"] for p in (5027, 5028)]
assert [x["repond"] for x in r] == [True, False] and r[0]["sources"]["93.184.216.34"]["nom"] == "scanb.example"

# Exploration du réseau ; Home Assistant lui-même est exclu
m = moteur()
for p in range(1, 20):
    m.paquet(tcp("192.168.1.10", "192.168.1.20", p, drap=2))
assert not m.alertes
for p in range(20, 30):
    m.paquet(tcp("192.168.1.10", "192.168.1.20", p, drap=2))
    m.paquet(tcp("192.168.1.45", "192.168.1.20", p, drap=2))
assert list(m.alertes) == ["scan:192.168.1.10"] and len(m.alertes["scan:192.168.1.10"]["infos"]["cibles"]) == 20

# Mots de passe en clair : détectés, jamais conservés
mqtt = lambda f: b"\x10\x20\x00\x04MQTT\x04" + bytes([f]) + b"\0\x3c\0\1a"
c = s.identifiant_en_clair
# base64("alice:secret") : on garde "alice", jamais "secret"
assert c(80, b"GET / HTTP/1.1\r\nAuthorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n") == ("HTTP", "alice")
assert c(80, b"POST /l HTTP/1.1\r\n\r\nusername=bob&password=SECRET") == ("HTTP", "bob")
assert c(8123, b'POST /l HTTP/1.1\r\n\r\n{"password": "SECRET"}') == ("HTTP", "")
assert c(80, b"GET /forgot-password HTTP/1.1\r\n\r\n") is None
assert c(1883, mqtt(0xC2)) == ("MQTT", "") and c(1883, mqtt(0x02)) is None
assert c(21, b"PASS SECRET\r\n") == ("FTP", "") and c(1883, b"\x10") is None and c(80, b"") is None
assert s.nom_utilisateur("a b;c@d.fr") == "abc@d.fr" 
m = moteur()
m.paquet(tcp("192.168.1.10", "93.184.216.34", 21, b"PASS SECRET\r\n"))
m.paquet(tcp("192.168.1.10", "192.168.1.68", 80, b"POST / HTTP/1.1\r\nAuthorization: Basic YWxpY2U6c2VjcmV0\r\n\r\n"))
a = m.alertes["clair:192.168.1.10:192.168.1.68:80"]
assert a["gravite"] == "moyenne" and a["infos"]["utilisateur"] == "alice" and a["infos"]["protocole"] == "HTTP"
assert "alice" in a["detail"] and a["infos"]["internet"] is False
m.sauver()
assert "clair:192.168.1.10:93.184.216.34:21" in m.alertes
# le mot de passe n'est jamais stocké, ni dans l'état ni dans l'API
assert "SECRET" not in open(m.fichier).read() and "secret" not in json.dumps(m.etat())

# ARP : un changement simple est normal, une alternance ou une box usurpée non
m = moteur()
m.paquet(arp(A, "192.168.1.10"))
m.paquet(arp(B, "192.168.1.10"))
assert not m.alertes
m.paquet(arp(A, "192.168.1.10"))
m.paquet(arp(A, "192.168.1.1"))
m.paquet(arp(B, "192.168.1.1"))
assert list(m.alertes) == ["arp:192.168.1.10", f"passerelle:192.168.1.1:{B}"]

# Nom DHCP hostile nettoyé
dh = bytearray(240)
dh[0], dh[28:34], dh[236:240] = 1, mac(A), b"\x63\x82\x53\x63"
assert s.lire_dhcp(bytes(dh) + b"\x0c\x0b<b>tel</b>!\xff") == (A, "btelb")

# Paquets tronqués ou aléatoires : aucune exception imprévue
import random  # noqa: E402
random.seed(1)
for base in (arp(A, "192.168.1.10"), udp("192.168.1.10", "192.168.1.45", 53, dns("a.b.c")), udp("0.0.0.0", "255.255.255.255", 67, bytes(dh)), tcp("192.168.1.10", "192.168.1.2", 1883, mqtt(0xC2))):
    for _ in range(3000):
        p = bytearray(base[:random.randrange(len(base) + 1)])
        for _ in range(3):
            if p:
                p[random.randrange(len(p))] = random.randrange(256)
        try:
            m.paquet(bytes(p))
        except (ValueError, IndexError, struct.error):
            pass

# Ports à risque : seul un port ouvert est signalé
m = moteur()
m.sous_reseaux = [ipaddress.ip_network("127.0.0.0/8")]
m.appareil(B, "127.0.0.9")
with socket.create_server(("127.0.0.9", 5555)):
    m.verifier_ports()
assert list(m.alertes) == [f"port:{B}:5555"] and m.appareils[B]["ports"] == [5555]

# Noms repris de Home Assistant : MAC, page web locale, le reste est écarté
assert s.lire_noms([["EC:71:DB:96:8F:D5", "Garage"], ["http://192.168.1.68:2323", "Tab <10>"], ["None", "x"],
                    ["homeassistant://hacs", "y"], ["http://192.168.1.68/", "autre"], ["http://1.2.3.4", None]]
                   ) == {"ec:71:db:96:8f:d5": "Garage", "192.168.1.68": "Tab 10"}
m = moteur()
m.appareil(B, "192.168.1.68")
m.appeler_ha = lambda *a: b'[["http://192.168.1.68:2323", "Tab 10"]]'
m.nommer()
assert m.nom("192.168.1.68") == "Tab 10 (192.168.1.68)"

# État relu après redémarrage
m.sauver()
assert s.Moteur({}).alertes == m.alertes

# Remise à zéro : alertes effacées (ignorées comprises), appareils gardés, puis de nouveau signalées
m.alerte("x", "elevee", "t", "d", "c")
m.alertes["x"]["ignoree"] = True
appareils, appels = dict(m.appareils), []
m.appeler_ha = lambda chemin, corps: appels.append(chemin)
serv = s.serveur(m, "127.0.0.1", "127.0.0.1")
threading.Thread(target=serv.serve_forever, daemon=True).start()
urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{serv.server_port}/api/reinitialiser",
                       b'{"tout":true}', {"Content-Type": "application/json"}), timeout=5)
serv.shutdown()
serv.server_close()
time.sleep(0.5)
assert m.alertes == {} and s.Moteur({}).alertes == {} and m.appareils == appareils and m.derniere_verif == 0
assert "services/persistent_notification/dismiss" in appels
m.alerte("x", "elevee", "t", "d", "c")
assert not m.alertes["x"]["ignoree"] and m.a_notifier
print("OK")
