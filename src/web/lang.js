// The language of the pages, before their own scripts: Chinese for every
// Chinese locale (zh-CN, zh-TW, zh-HK, yue, ...), written in Traditional
// characters for all of them, else English.
// English is the key: what has no entry in zh.json stays English.
//   L('Sent {0} files', n)  a text of the page
//   LM(s)                   a message made by the program, matched by pattern
var L, LM, LOCALE;
(function (ZH) {
  var tags = navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language || ''];
  var chinese = /^(zh|yue|cmn|nan|hak|wuu|lzh)\b/i;
  var tag = tags.find(function (t) { return chinese.test(t) || /^en\b/i.test(t); }) || '';
  var zh = chinese.test(tag);
  var has = function (o, k) { return Object.prototype.hasOwnProperty.call(o, k); };
  var fill = function (s, a) { return s.replace(/\{(\d)\}/g, function (_, i) { return a[i]; }); };

  L = function (s) {
    return fill(zh && has(ZH.ui, s) ? ZH.ui[s] : s, Array.prototype.slice.call(arguments, 1));
  };
  // Between two sentences: Chinese has no space there.
  L.sp = zh ? '' : ' ';
  LM = function (s) { return s; };
  if (!zh) return;

  // Dates in Traditional characters too.
  LOCALE = /^zh-(hant|tw|hk|mo)\b/i.test(tag) ? tag : 'zh-TW';
  document.documentElement.lang = 'zh-Hant';

  // The most specific pattern first: one that starts with a fixed text, then
  // the one with the most of it.
  var pats = Object.keys(ZH.msg).filter(function (k) { return /\{\d\}/.test(k); }).map(function (k) {
    var lit = k.split(/\{\d\}/);
    return {
      first: lit[0] ? 1 : 0, len: lit.join('').length, to: ZH.msg[k],
      re: new RegExp('^' + lit.map(function (p) { return p.replace(/[.*+?^${}()|[\]\\\/]/g, '\\$&'); }).join('(.*?)') + '$')
    };
  }).sort(function (a, b) { return b.first - a.first || b.len - a.len; });
  function msg(s) {
    if (has(ZH.msg, s)) return ZH.msg[s];
    for (var i = 0; i < pats.length; i++) {
      var m = pats[i].re.exec(s);
      if (m) return fill(pats[i].to, m.slice(1).map(msg));
    }
    return s;
  }
  var known = new Map(); // the app asks for the same lines again and again
  LM = function (s) {
    s = String(s == null ? '' : s);
    if (known.has(s)) return known.get(s);
    var r = s.split('\n').map(function (l) {
      var p = /^(\s*(?:\d\d:\d\d:\d\dZ\s+)?)(.*)$/.exec(l); // a log line starts with the time
      return p ? p[1] + msg(p[2]) : l;
    }).join('\n');
    if (known.size > 500) known.clear();
    known.set(s, r);
    return r;
  };

  // The texts in the HTML. data-m: one message, although it has markup in it.
  function text(s) {
    var k = s.replace(/\s+/g, ' ').trim();
    if (!k) return s;
    var t = has(ZH.ui, k) ? ZH.ui[k] : msg(k);
    return t === k ? s : /^\s/.exec(s) ? ' ' + t : t;
  }
  document.querySelectorAll('[data-m]').forEach(function (e) { e.textContent = text(e.textContent); });
  var w = document.createTreeWalker(document.documentElement, NodeFilter.SHOW_TEXT), n, todo = [];
  while ((n = w.nextNode())) if (!n.parentNode.closest('script,style,noscript,svg,[translate=no],[data-m]')) todo.push(n);
  todo.forEach(function (n) { n.data = text(n.data); });
  ['title', 'placeholder', 'aria-label', 'alt'].forEach(function (a) {
    document.querySelectorAll('[' + a + ']').forEach(function (e) {
      var v = e.getAttribute(a);
      if (has(ZH.ui, v)) e.setAttribute(a, ZH.ui[v]);
    });
  });
})({{ZH}});
