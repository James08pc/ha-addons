#!/usr/bin/with-contenv bashio
# Passerelle 10.0.0.1 -> Livebox (192.168.1.1) : NAT + DHCP
set -e

IFACE=$(bashio::config 'interface')
ADDR=$(bashio::config 'adresse')
WAN=$(bashio::config 'interface_sortie')
DHCP=$(bashio::config 'dhcp')
DHCP_START=$(bashio::config 'dhcp_debut')
DHCP_END=$(bashio::config 'dhcp_fin')
DNS=$(bashio::config 'dns')

GW_IP="${ADDR%/*}"
eval "$(ipcalc -n -p -m "$ADDR")"   # NETWORK, PREFIX, NETMASK
NET="${NETWORK}/${PREFIX}"

if [ -z "$WAN" ] || [ "$WAN" = "null" ]; then
    WAN=$(ip route show default | awk '/default/ {print $5; exit}')
fi

if ! ip link show "$IFACE" >/dev/null 2>&1; then
    bashio::exit.nok "Interface '$IFACE' introuvable. Interfaces disponibles : $(ls /sys/class/net | tr '\n' ' ')"
fi

bashio::log.info "Réseau ${NET} sur ${IFACE} (passerelle ${GW_IP}) -> sortie Internet par ${WAN}"

# 1. Adresse 10.0.0.1 sur l'interface
ip link set "$IFACE" up
if ! ip -4 addr show dev "$IFACE" | grep -q "inet ${GW_IP}/"; then
    ip addr add "$ADDR" dev "$IFACE"
    bashio::log.info "Adresse ${ADDR} ajoutée sur ${IFACE}"
fi

OTHERS=$(ip -o -4 addr show | awk -v ip="${GW_IP}/" -v i="$IFACE" 'index($4, ip) == 1 && $2 != i {print $2}' | tr '\n' ' ')
if [ -n "$OTHERS" ]; then
    bashio::log.warning "${GW_IP} est aussi sur ${OTHERS}: désactivez IPv4 sur cette carte (Paramètres > Système > Réseau)"
fi

# 2. Routage IP
if [ "$(cat /proc/sys/net/ipv4/ip_forward)" != "1" ]; then
    echo 1 > /proc/sys/net/ipv4/ip_forward \
        || bashio::log.warning "Impossible d'activer ip_forward (normalement déjà actif sur HA OS)"
fi

# 3. Choix du bon iptables (celui qu'utilise Docker sur l'hôte)
IPT=""
for c in iptables-legacy iptables-nft iptables; do
    if command -v "$c" >/dev/null 2>&1 && "$c" -t filter -S DOCKER-USER >/dev/null 2>&1; then
        IPT="$c"; break
    fi
done
[ -z "$IPT" ] && IPT=iptables
FWD_CHAIN=FORWARD
"$IPT" -t filter -S DOCKER-USER >/dev/null 2>&1 && FWD_CHAIN=DOCKER-USER
bashio::log.info "Utilisation de ${IPT} (chaîne ${FWD_CHAIN})"

RULES=(
    "nat POSTROUTING -s ${NET} ! -d ${NET} -o ${WAN} -j MASQUERADE"
    # Chaque règle est insérée en tête : la dernière de la liste est évaluée la première.
    # Sans -i : sur un mini PC, câble et Wi-Fi peuvent recevoir tous deux le trafic 10.0.0.x
    "filter ${FWD_CHAIN} -s ${NET} ! -d ${NET} -o ${WAN} -j ACCEPT"
    # Internet seulement : ni le réseau de la box, ni les réseaux internes de Home Assistant (172.30.x)
    "filter ${FWD_CHAIN} -s ${NET} -d 192.168.0.0/16 -m conntrack --ctstate NEW -j DROP"
    "filter ${FWD_CHAIN} -s ${NET} -d 172.16.0.0/12 -m conntrack --ctstate NEW -j DROP"
    "filter ${FWD_CHAIN} -s ${NET} -d 10.0.0.0/8 -m conntrack --ctstate NEW -j DROP"
    # Notre propre réseau échappe au DROP ci-dessus (sans iprange : module absent de HA OS)
    "filter ${FWD_CHAIN} -s ${NET} -d ${NET} -j RETURN"
    # Exceptions : le DNS donné aux appareils et les ports publiés par Home Assistant (MQTT...)
    "filter ${FWD_CHAIN} -s ${NET} -d ${DNS} -p udp --dport 53 -j ACCEPT"
    "filter ${FWD_CHAIN} -s ${NET} -d ${DNS} -p tcp --dport 53 -j ACCEPT"
    "filter ${FWD_CHAIN} -s ${NET} -m conntrack --ctstate DNAT -j ACCEPT"
    "filter ${FWD_CHAIN} -d ${NET} -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
)

add_rules() {
    for r in "${RULES[@]}"; do
        set -- $r; t=$1; shift
        "$IPT" -t "$t" -C "$@" 2>/dev/null || "$IPT" -t "$t" -I "$@"
    done
}
del_rules() {
    for r in "${RULES[@]}"; do
        set -- $r; t=$1; shift
        "$IPT" -t "$t" -D "$@" 2>/dev/null || true
    done
}

del_rules  # restes d'un arrêt brutal : l'ordre des règles compte
add_rules
bashio::log.info "NAT actif : ${NET} -> Internet via ${WAN}"

# Page d'état (Ingress). Accessoire : son échec ne doit jamais arrêter la passerelle.
WWW=/tmp/www
page() {
    {
        echo '<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="30">'
        echo '<meta name="viewport" content="width=device-width"><title>Passerelle</title>'
        echo '<body style="font-family:sans-serif;background:#111;color:#eee;padding:1em">'
        echo "<h2>Passerelle ${GW_IP}</h2><p>Appareils sur <b>${IFACE}</b>, sortie Internet par <b>${WAN}</b></p>"
        echo '<h3>Appareils vus récemment</h3><pre>'
        ip -4 neigh show | awk -v p="${GW_IP%.*}." 'index($1, p) == 1 && /lladdr/ {print $1}' | sort -u -t . -k4 -n
        echo "</pre><p>Mis à jour à $(date +%H:%M:%S)</p>"
    } > "${WWW}/index.html"
}
WEB_PIDS=""
start_web() {
    mkdir -p "$WWW"
    printf 'A:172.30.32.2\nD:*\n' > /tmp/httpd.conf   # seul le relais Ingress de Home Assistant
    page
    while sleep 30; do page || true; done &
    WEB_PIDS=$!
    httpd -f -p "${WEB_ADDR:-172.30.32.1}:8974" -h "$WWW" -c /tmp/httpd.conf &
    WEB_PIDS="$WEB_PIDS $!"
}
start_web || bashio::log.warning "Page d'état indisponible (la passerelle fonctionne)"

# Serveur d'heure sur 10.0.0.1 (caméras). Sert l'horloge de Home Assistant sans jamais la régler (-x).
cat > /tmp/chrony.conf <<EOF
local stratum 10
allow ${NET}
bindaddress ${GW_IP}
cmdport 0
pidfile /tmp/chronyd.pid
EOF
chronyd -d -x -u root -f /tmp/chrony.conf &
NTP_PID=$!
sleep 1
if kill -0 "$NTP_PID" 2>/dev/null; then
    bashio::log.info "Serveur d'heure (NTP) actif sur ${GW_IP}"
else
    bashio::log.warning "Serveur d'heure indisponible (la passerelle fonctionne)"
fi

PID=""
cleanup() {
    bashio::log.info "Arrêt : suppression des règles NAT"
    del_rules
    for p in $PID $WEB_PIDS $NTP_PID; do kill "$p" 2>/dev/null || true; done
    exit 0
}
trap cleanup TERM INT

# 4. DHCP (seulement sur une carte réseau dédiée, sinon conflit avec la Livebox)
if bashio::var.true "$DHCP"; then
    if [ "$IFACE" = "$WAN" ]; then
        bashio::log.warning "DHCP désactivé : ${IFACE} est aussi la carte vers la Livebox (conflit DHCP). Configurez les appareils en IP fixe 10.0.0.x, passerelle ${GW_IP}."
    else
        bashio::log.info "DHCP ${DHCP_START} -> ${DHCP_END} sur ${IFACE}"
        dnsmasq -k --port=0 --no-resolv \
            --interface="$IFACE" --bind-dynamic \
            --dhcp-range="${DHCP_START},${DHCP_END},${NETMASK},12h" \
            --dhcp-option=option:router,"$GW_IP" \
            --dhcp-option=option:dns-server,"$DNS" \
            --dhcp-authoritative \
            --dhcp-leasefile=/data/dnsmasq.leases \
            --log-dhcp --log-facility=- &
        PID=$!
        wait "$PID"
        exit 0
    fi
fi

sleep infinity &
PID=$!
wait "$PID"
