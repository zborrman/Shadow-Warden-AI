// Runtime half of the site translator (i18n phase 2). Loaded only by the
// /fr /de /es /it copies that i18n/translate.mjs writes. The static text is
// already translated in the HTML; this translates what the page's own scripts
// draw later (FraudScore results, the pricing summary), from the catalog the
// build embedded in <script id="sw-i18n">: exact strings, plus patterns where
// {0}, {1}… stand for a number or another translatable string.
(function () {
  var el = document.getElementById('sw-i18n');
  if (!el) return;
  var D;
  try { D = JSON.parse(el.textContent); } catch (e) { return; }
  var X = D.x || {};
  var P = (D.p || []).map(function (kv) {
    var src = kv[0].replace(/[.*+?^$()|[\]\\]/g, '\\$&').replace(/\\?\{(\d)\\?\}/g, '(.+?)');
    var order = (kv[0].match(/\{(\d)\}/g) || []).map(function (m) { return Number(m[1]); });
    return { re: new RegExp('^' + src + '$'), to: kv[1], order: order };
  });
  var norm = function (s) { return s.replace(/[\s ]+/g, ' ').trim(); };
  function tr(s) {
    var t = norm(s);
    if (!t) return undefined;
    if (Object.prototype.hasOwnProperty.call(X, t)) return X[t];
    for (var i = 0; i < P.length; i++) {
      var m = P[i].re.exec(t);
      if (!m) continue;
      var out = P[i].to;
      P[i].order.forEach(function (n, j) {
        var g = m[j + 1].trim();
        var r = tr(g);
        out = out.split('{' + n + '}').join(r === undefined ? g : r);
      });
      return out;
    }
    return undefined;
  }
  var SKIP = { SCRIPT: 1, STYLE: 1, CODE: 1, PRE: 1, KBD: 1, SAMP: 1, TEXTAREA: 1, SVG: 1 };
  var ATTRS = ['title', 'aria-label', 'placeholder'];
  function skipped(n) {
    for (var p = n; p && p.nodeType === 1; p = p.parentNode) {
      if (SKIP[p.nodeName.toUpperCase()] || p.getAttribute('translate') === 'no') return true;
    }
    return false;
  }
  // What this script wrote, per node: never translate its own output again
  // (a pattern such as "{0}:" would otherwise match the French "Haut :").
  var mine = new WeakMap();
  function text(n) {
    if (mine.get(n) === n.nodeValue) return;
    if (!n.nodeValue || !/\p{L}/u.test(n.nodeValue) || skipped(n.parentNode)) return;
    var r = tr(n.nodeValue);
    if (r === undefined || r === norm(n.nodeValue)) return;
    var v = n.nodeValue;
    n.nodeValue = (/^\s/.test(v) ? ' ' : '') + r + (/\s$/.test(v) ? ' ' : '');
    mine.set(n, n.nodeValue);
  }
  function attrs(e) {
    if (skipped(e)) return;
    ATTRS.forEach(function (a) {
      var v = e.getAttribute(a);
      if (!v || e.getAttribute('data-i18n-' + a) === v) return;
      var r = tr(v);
      if (r !== undefined && r !== v) { e.setAttribute('data-i18n-' + a, r); e.setAttribute(a, r); }
    });
  }
  function walk(root) {
    if (root.nodeType === 3) return text(root);
    if (root.nodeType !== 1) return;
    attrs(root);
    var w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT | NodeFilter.SHOW_ELEMENT);
    for (var n = w.nextNode(); n; n = w.nextNode()) n.nodeType === 3 ? text(n) : attrs(n);
  }
  function start() {
    walk(document.body);
    new MutationObserver(function (ms) {
      ms.forEach(function (m) {
        if (m.type === 'characterData') text(m.target);
        else if (m.type === 'attributes') attrs(m.target);
        else m.addedNodes.forEach(walk);
      });
    }).observe(document.body, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ATTRS });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
})();
