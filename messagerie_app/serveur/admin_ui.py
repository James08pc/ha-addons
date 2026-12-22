"""HTML of the Home Assistant admin page (no external assets, follows the system's light/dark theme)."""
from html import escape

CSS = """
:root{color-scheme:light dark;--bg:#f3f6f5;--card:#fff;--ink:#13201d;--soft:#5d6f6a;--line:#e1e9e6;--accent:#0b7a68;--accent2:#19b394;--danger:#c4362f}
@media(prefers-color-scheme:dark){:root{--bg:#0e1413;--card:#18211f;--ink:#e8f0ee;--soft:#93a7a1;--line:#27332f;--danger:#ff8078}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.45 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:60rem;margin:auto;padding:1.25rem;display:grid;gap:1rem;grid-template-columns:repeat(auto-fit,minmax(19rem,1fr));align-items:start}
.hero{grid-column:1/-1;border-radius:1.5rem;padding:1.5rem;color:#fff;background:linear-gradient(135deg,#075e51,var(--accent2))}
.hero h1{margin:0;font-size:1.6rem;letter-spacing:-.02em}
.hero p{margin:.25rem 0 0;opacity:.9}
.chips{display:flex;gap:.5rem;flex-wrap:wrap;margin-top:1rem}
.chips span{background:#fff2;border-radius:2rem;padding:.25rem .8rem;font-size:.85rem}
.card{background:var(--card);border:1px solid var(--line);border-radius:1.25rem;padding:1.25rem;box-shadow:0 8px 30px #0000000d}
.wide{grid-column:1/-1}
h2{margin:0 0 .9rem;font-size:1.05rem}
.invite{display:flex;gap:.6rem;flex-wrap:wrap}
input,button{font:inherit;border-radius:.8rem}
input[name=label]{flex:1;min-width:11rem;padding:.75rem 1rem;border:1px solid var(--line);background:var(--bg);color:var(--ink)}
button{cursor:pointer;border:0;padding:.75rem 1.1rem;font-weight:600;background:var(--accent);color:#fff}
button.quiet{background:transparent;color:var(--danger);padding:.45rem .7rem;border:1px solid var(--line)}
button.role{color:var(--accent)}
li{flex-wrap:wrap}
button:hover{filter:brightness(1.12)}
:focus-visible{outline:3px solid var(--accent2);outline-offset:2px}
ul{list-style:none;margin:0;padding:0}
li{display:flex;align-items:center;gap:.8rem;padding:.65rem 0;border-top:1px solid var(--line)}
li:first-child{border-top:0}
.avatar{width:2.6rem;height:2.6rem;border-radius:50%;display:grid;place-items:center;flex:none;font-weight:700;color:#fff;background:hsl(var(--h) 55% 42%)}
.who{flex:1;min-width:0;overflow-wrap:anywhere}
.who small{display:block;color:var(--soft)}
.empty{color:var(--soft);margin:0}
.alert{grid-column:1/-1;border-color:var(--danger);color:var(--danger)}
.qr{text-align:center}
.qr svg{width:min(100%,18rem);height:auto;background:#fff;border-radius:1rem;padding:.25rem}
.qr p{color:var(--soft);margin-bottom:0}
"""


def _row(name, detail, button, action, field, value, confirm="", extra=""):
    hue = sum(name.encode()) * 47 % 360
    ask = f' onsubmit="return confirm(\'{confirm}\')"' if confirm else ""
    return (f'<li><span class="avatar" style="--h:{hue}" aria-hidden="true">{escape(name[:1].upper())}</span>'
            f'<span class="who"><b>{escape(name)}</b><small>{escape(detail)}</small></span>{extra}'
            f'<form method="post" action="{action}"{ask}><input type="hidden" name="{field}" value="{value}">'
            f'<button class="quiet">{button}</button></form></li>')


def render(members, invites, ready, notice="", qr=None):
    """members: (id, pseudo, label, admin); invites: (token_hash, label, days_left); qr: (label, svg)."""
    who = "".join(_row(p, ("Administrateur · " if admin else "") + f"Invitation « {label} »", "Exclure", "revoke", "id", i,
                       "Exclure ce membre ?", f'<form method="post" action="role"><input type="hidden" name="id" value="{i}">'
                       f'<button class="quiet role">{"Retirer admin" if admin else "Nommer admin"}</button></form>')
                  for i, p, label, admin in members)
    pending = "".join(_row(label, f"Expire dans {days} j", "Annuler", "cancel", "token", token)
                      for token, label, days in invites)
    if not ready:
        notice = "Renseignez d’abord « public_url » dans la configuration du module."
    alert = f'<div class="card alert" role="alert">{escape(notice)}</div>' if notice else ""
    code = (f'<section class="card wide qr"><h2>QR code pour {escape(qr[0])}</h2>{qr[1]}'
            "<p>Valable 7 jours, pour <b>une seule</b> personne. Il ne sera plus affiché.</p></section>") if qr else ""
    return ('<!doctype html><html lang="fr"><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1"><title>Messagerie</title>'
            f"<style>{CSS}</style><main>"
            '<header class="hero"><h1>Messagerie privée</h1><p>Vos échanges sont chiffrés de bout en bout.</p>'
            f'<div class="chips"><span>Membres : {len(members)}</span><span>Invitations en attente : {len(invites)}</span></div></header>'
            f"{alert}"
            '<section class="card wide"><h2>Inviter quelqu’un</h2><form class="invite" method="post" action="invite">'
            '<input name="label" placeholder="Pour qui ? (ex. Marie)" aria-label="Pour qui ?" required maxlength="40">'
            "<button>Créer le QR code</button></form></section>"
            f"{code}"
            '<section class="card"><h2>Membres</h2>'
            + (f"<ul>{who}</ul>" if who else '<p class="empty">Personne pour l’instant.</p>')
            + '</section><section class="card"><h2>Invitations en attente</h2>'
            + (f"<ul>{pending}</ul>" if pending else '<p class="empty">Aucune invitation en attente.</p>')
            + "</section></main></html>")
