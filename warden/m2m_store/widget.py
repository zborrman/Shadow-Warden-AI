"""
warden/m2m_store/widget.py
──────────────────────────
Task 13: the embeddable sales widget for a seller's own website.

The script a client site includes is served by the public storefront; it talks only to that
storefront's own public endpoints (config, chat, checkout plan, attribution). This module owns

* the **gate** every widget request passes: the store is open with feeds on (``ai_feeds.open_store``),
  the source belongs to that store and is ACTIVE, and, when the browser sent an ``Origin`` or
  ``Referer``, its host is the source's verified domain (or ``www.`` of it). Anything else is the
  same 404, so a caller learns nothing about which stores or sources exist.
* the **script**: vanilla ES2020, one closed Shadow DOM, text built with ``textContent`` only (a
  catalog string is never parsed as HTML), WebMCP tools when the browser offers them.

An ``Origin`` header is not authentication - a server-side client can send any - so it scopes the
widget to the domain the seller proved; it does not protect anything the public endpoints would not
already answer.
"""
from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urlsplit

from . import connected_sites as csites
from . import telemetry
from .inventory import _db_lock

SOURCE_ID_RE = r"^[0-9a-f]{32}$"
SLUG_OK = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
WIDGET_IP_LIMITS = ((60, 60),)
WIDGET_SLUG_LIMITS = ((60, 600),)


class WidgetNotFoundError(Exception):
    """Every gate failure. HTTP 404, with no detail."""


def request_host(origin: str | None, referer: str | None) -> str | None:
    """None when the browser sent neither header; "" when one was sent but is not a usable origin."""
    raw = origin if origin else referer
    if not raw:
        return None
    try:
        host = urlsplit(raw).hostname
    except ValueError:
        return ""
    return (host or "").lower()


def host_matches(domain: str, host: str | None) -> bool:
    """True when no header was sent (nothing to compare) or the host is the domain or its www form."""
    if host is None:
        return True
    d = domain.lower()
    return host in (d, "www." + d)


def widget_site(store: dict[str, Any], source_id: str, origin: str | None, referer: str | None) -> dict[str, Any]:
    if not re.fullmatch(SOURCE_ID_RE, source_id or ""):
        raise WidgetNotFoundError
    with _db_lock, csites._conn() as con:
        row = con.execute(
            "SELECT id, domain FROM m2m_connected_sites WHERE id=? AND store_id=? AND status='ACTIVE'"
            " AND verified_at IS NOT NULL", (source_id, store["id"])).fetchone()
    if row is None:
        raise WidgetNotFoundError
    if not host_matches(row["domain"], request_host(origin, referer)):
        telemetry.security_event(store.get("slug"), "widget_origin_mismatch")
        raise WidgetNotFoundError
    return {"id": row["id"], "domain": row["domain"]}


def config(store: dict[str, Any], site: dict[str, Any]) -> dict[str, Any]:
    from .sales_workbench import saved_config  # late: it imports the sales agent

    slug = store["slug"]
    texts = saved_config(store["id"])
    return {"agent": {"name": texts.agent_display_name, "welcome": texts.welcome_message,
                      "prompts": texts.starter_prompts},
            "store_slug": slug, "source_id": site["id"], "domain": site["domain"], "theme": "auto",
            "endpoints": {"chat": f"/s/{slug}/agent/chat", "checkout_plan": f"/s/{slug}/agent/checkout-plan",
                          "mcp": f"/s/{slug}/mcp", "attribution": f"/s/{slug}/agent/attribution/confirm"}}


def cors_headers(origin: str | None) -> dict[str, str]:
    """Echo the Origin only on an answer that already passed the gate."""
    return {"Access-Control-Allow-Origin": origin, "Vary": "Origin"} if origin else {}


_JS = r"""(()=>{
'use strict';
const SLUG=__SLUG__;
const cs=document.currentScript;
if(!cs||!cs.src||!cs.dataset.sourceId||window.__swWidget)return;
window.__swWidget=1;
const SID=cs.dataset.sourceId,BASE=new URL(cs.src).origin,P=BASE+'/s/'+SLUG;
let sess;
try{sess=sessionStorage.getItem('sw_sid')}catch(e){}
if(!sess||!/^[0-9a-f]{32}$/.test(sess)){
const b=new Uint8Array(16);crypto.getRandomValues(b);
sess=Array.from(b,x=>x.toString(16).padStart(2,'0')).join('');
try{sessionStorage.setItem('sw_sid',sess)}catch(e){}}
// The portal redirects a path without its trailing slash, and a preflight cannot follow a redirect.
const j=(path,body)=>fetch(P+path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),credentials:'omit'}).then(r=>r.ok?r.json():Promise.reject(r.status));
const money=(a,c)=>a==null?'price not listed':a.toFixed(2)+' '+c;
function mk(t,c,x){const e=document.createElement(t);if(c)e.className=c;if(x!=null)e.textContent=x;return e}
let CFG=null,domain='';
const go=(pid,q)=>j('/agent/checkout-plan/',{session_id:sess,source_id:SID,items:[{product_id:pid,quantity:q||1}]}).then(p=>{
const h=(p.handoff_urls||[])[0];
if(!h)return null;
const u=new URL(h.handoff_url);
if(u.protocol!=='https:'||u.hostname!==domain)return null;
return u.href});
const tools=[
{name:'search_site_catalog',description:'Search the products this website has listed.',
inputSchema:{type:'object',properties:{query:{type:'string',maxLength:500}},required:['query'],additionalProperties:false},
execute:async a=>({content:[{type:'text',text:JSON.stringify(await j('/agent/chat/',{session_id:sess,message:String(a.query||'').slice(0,500),source_id:SID}))}]})},
{name:'compare_site_products',description:'Compare 2 to 4 listed products of this website.',
inputSchema:{type:'object',properties:{product_ids:{type:'array',items:{type:'string'},minItems:2,maxItems:4}},required:['product_ids'],additionalProperties:false},
execute:async a=>{const ids=(a.product_ids||[]).filter(x=>String(x).startsWith(SID+':'));
const r=await j('/mcp/?source_id='+SID,{jsonrpc:'2.0',id:1,method:'tools/call',params:{name:'compare_products',arguments:{product_ids:ids}}});
return r.result||{content:[{type:'text',text:'Could not compare.'}],isError:true}}},
{name:'prepare_site_cart_handoff',description:'Prepare a signed link to this website\'s own cart. Nothing is bought.',
inputSchema:{type:'object',properties:{product_id:{type:'string'},quantity:{type:'integer',minimum:1,maximum:50}},required:['product_id'],additionalProperties:false},
execute:async a=>{if(!String(a.product_id).startsWith(SID+':'))return{content:[{type:'text',text:'Unknown product.'}],isError:true};
const p=await j('/agent/checkout-plan/',{session_id:sess,source_id:SID,items:[{product_id:String(a.product_id),quantity:Number(a.quantity)||1}]});
return{content:[{type:'text',text:JSON.stringify(p)}]}}}];
function webmcp(){const m=navigator.modelContext;if(m&&typeof m.provideContext==='function'){try{m.provideContext({tools})}catch(e){}}}
function ui(){
const host=document.createElement('div');
host.style.cssText='all:initial;position:fixed;z-index:2147483000;right:16px;bottom:16px';
const root=host.attachShadow({mode:'closed'});
const st=mk('style',null,`
:host{all:initial}
.w{--bg:#fff;--fg:#0f172a;--mu:#475569;--bd:#cbd5e1;--ac:#4f46e5;--on:#fff;font:14px/1.45 system-ui,sans-serif;color:var(--fg)}
@media(prefers-color-scheme:dark){.w{--bg:#0f172a;--fg:#f1f5f9;--mu:#94a3b8;--bd:#334155;--ac:#818cf8;--on:#0f172a}}
button{font:inherit;cursor:pointer}
.l{width:52px;height:52px;border-radius:26px;border:0;background:var(--ac);color:var(--on);font-weight:700;box-shadow:0 4px 16px #0004}
.d{display:none;flex-direction:column;width:min(360px,calc(100vw - 32px));height:min(520px,calc(100vh - 100px));background:var(--bg);border:1px solid var(--bd);border-radius:12px;box-shadow:0 8px 32px #0005;overflow:hidden;margin-bottom:10px}
.o .d{display:flex}.o .l{display:none}
.h{display:flex;justify-content:space-between;align-items:center;padding:10px 12px;border-bottom:1px solid var(--bd);font-weight:600}
.x{background:none;border:0;color:var(--fg);font-size:18px}
.m{flex:1;overflow:auto;padding:10px;display:flex;flex-direction:column;gap:8px}
.b{padding:8px 10px;border-radius:10px;border:1px solid var(--bd);white-space:pre-wrap;overflow-wrap:anywhere;max-width:92%}
.u{align-self:flex-end;background:var(--ac);color:var(--on);border-color:var(--ac)}
.c{border:1px solid var(--bd);border-radius:10px;padding:8px;display:flex;flex-direction:column;gap:4px}
.s{align-self:flex-start;border:1px solid var(--bd);background:none;color:var(--fg);border-radius:8px;padding:4px 10px}
.c b{overflow-wrap:anywhere}.c span{color:var(--mu);font-size:12px}
.c button{align-self:flex-start;border:1px solid var(--ac);background:none;color:var(--ac);border-radius:8px;padding:4px 10px}
form{display:flex;gap:6px;padding:8px;border-top:1px solid var(--bd)}
input{flex:1;min-width:0;font:inherit;padding:8px;border:1px solid var(--bd);border-radius:8px;background:var(--bg);color:var(--fg)}
form button{border:0;background:var(--ac);color:var(--on);border-radius:8px;padding:0 12px}
.n{font-size:11px;color:var(--mu);padding:0 10px 6px}
`);
const w=mk('div','w'),dr=mk('div','d'),hd=mk('div','h'),ti=mk('span',null,(CFG.agent||{}).name||'Ask about our products'),
cl=mk('button','x','×'),ms=mk('div','m'),fm=document.createElement('form'),
inp=mk('input'),sd=mk('button',null,'Send'),lc=mk('button','l','Chat');
cl.type='button';cl.setAttribute('aria-label','Close');lc.type='button';sd.type='submit';
inp.maxLength=500;inp.placeholder='Search, compare, or ask about a spec';inp.setAttribute('aria-label','Your message');
hd.append(ti,cl);fm.append(inp,sd);
dr.append(hd,ms,mk('div','n','Answers come from the seller\'s listed catalog. Nothing is bought in this chat.'),fm);
w.append(dr,lc);root.append(st,w);document.body.append(host);
lc.setAttribute('aria-label','Open product chat');
const open=v=>{w.classList.toggle('o',v);if(v)inp.focus()};
lc.onclick=()=>open(true);cl.onclick=()=>open(false);
const say=(t,me)=>{const b=mk('div','b'+(me?' u':''),t);ms.append(b);ms.scrollTop=ms.scrollHeight};
const card=i=>{const c=mk('div','c');c.append(mk('b',null,i.title),mk('span',null,money(i.price_amount,i.currency)+(i.in_stock?'':' - out of stock')));
if(i.in_stock&&i.price_amount!=null){const b=mk('button',null,'Buy on '+domain);b.type='button';
b.onclick=()=>{b.disabled=true;go(i.product_id,1).then(u=>{if(u)location.assign(u);else{b.disabled=false;say('That product cannot be bought from here right now.')}}).catch(()=>{b.disabled=false;say('Could not prepare the link. Try again later.')})};c.append(b)}
ms.append(c)};
say((CFG.agent||{}).welcome||'Hi! Ask me about the products on '+domain+'.');
((CFG.agent||{}).prompts||[]).forEach(t=>{const b=mk('button','s',t);b.type='button';b.onclick=()=>{inp.value=t;fm.requestSubmit()};ms.append(b)});
fm.onsubmit=e=>{e.preventDefault();const q=inp.value.trim();if(!q)return;inp.value='';say(q,1);
j('/agent/chat/',{session_id:sess,message:q,source_id:SID}).then(r=>{say(r.reply_text);(r.recommended_items||[]).slice(0,5).forEach(card)}).catch(s=>say(s===429?'Too many messages. Please wait a minute.':'The assistant is not available right now.'))};
}
fetch(P+'/widget/config.json?source_id='+encodeURIComponent(SID),{credentials:'omit'}).then(r=>r.ok?r.json():null).then(c=>{
if(!c||c.source_id!==SID)return;CFG=c;domain=c.domain;
const run=()=>{ui();webmcp()};
document.body?run():document.addEventListener('DOMContentLoaded',run)}).catch(()=>{});
})();
"""


def script_for(slug: str) -> str:
    if not SLUG_OK.match(slug):
        raise WidgetNotFoundError
    return _JS.replace("__SLUG__", json.dumps(slug))
