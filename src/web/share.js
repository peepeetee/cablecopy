(function () {
'use strict';
var B = JSON.parse(document.getElementById('boot').textContent);
var $ = function (id) { return document.getElementById(id); };
var ls = B.ls, sel = new Set(), filter = '', seen = null;
// No key over a direct cable: links are plain addresses then.
var KEYQ = B.key ? '?k=' + encodeURIComponent(B.key) : '', KEYNOTE = B.key ? L(' (it includes the access key)') : '';
var sort = { key: 'name', desc: false };
try { var ss = JSON.parse(localStorage.getItem('cablecopy.sort')); if (ss && ss.key) sort = ss; } catch (e) {}

/* ---------- helpers ---------- */
function el(tag, attrs, kids) {
  var e = document.createElement(tag);
  if (attrs) for (var k in attrs) {
    var v = attrs[k];
    if (v == null || v === false) continue;
    if (k === 'text') e.textContent = v;
    else if (k === 'cls') e.className = v;
    else if (k.slice(0, 2) === 'on') e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? '' : v);
  }
  (kids || []).forEach(function (c) { if (c != null) e.appendChild(typeof c === 'string' ? document.createTextNode(c) : c); });
  return e;
}
function icon(name, cls) {
  var s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  s.setAttribute('aria-hidden', 'true');
  if (cls) s.setAttribute('class', cls);
  var u = document.createElementNS('http://www.w3.org/2000/svg', 'use');
  u.setAttribute('href', '#i-' + name);
  s.appendChild(u);
  return s;
}
function hb(n) {
  if (n < 1024) return n + ' B';
  var u = ['KiB', 'MiB', 'GiB', 'TiB', 'PiB'], i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return (n < 10 ? n.toFixed(2) : n < 100 ? n.toFixed(1) : n.toFixed(0)) + ' ' + u[i];
}
function files(n) { return n === 1 ? L('{0} file', n) : L('{0} files', n); }
function rate(bps) { // bytes per second -> Gb/s or Mb/s
  var b = bps * 8;
  return b >= 1e9 ? (b / 1e9).toFixed(b >= 1e10 ? 1 : 2) + ' Gb/s' : (b / 1e6).toFixed(b >= 1e8 ? 0 : 1) + ' Mb/s';
}
function eta(s) {
  if (!isFinite(s) || s < 0) return '';
  s = Math.ceil(s);
  if (s < 60) return L('{0} s left', s);
  if (s < 3600) return L('{0} min {1} s left', Math.floor(s / 60), s % 60);
  return L('{0} h {1} min left', Math.floor(s / 3600), Math.floor(s % 3600 / 60));
}
var fmtFull = new Intl.DateTimeFormat(LOCALE, { dateStyle: 'full', timeStyle: 'medium' });
var fmtTime = new Intl.DateTimeFormat(LOCALE, { hour: '2-digit', minute: '2-digit' });
var fmtDay = new Intl.DateTimeFormat(LOCALE, { month: 'short', day: 'numeric' });
var fmtDate = new Intl.DateTimeFormat(LOCALE, { year: 'numeric', month: 'short', day: 'numeric' });
function when(secs) {
  if (!secs) return '–';
  var d = new Date(secs * 1000), now = new Date(), diff = (now - d) / 1000;
  if (diff < 45 && diff > -60) return L('just now');
  if (diff < 3600 && diff > 0) return L('{0} min ago', Math.round(diff / 60));
  var today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  if (d >= today) return L('Today {0}', fmtTime.format(d));
  if (d >= new Date(today - 864e5)) return L('Yesterday {0}', fmtTime.format(d));
  if (d.getFullYear() === now.getFullYear()) return L('{0}, {1}', fmtDay.format(d), fmtTime.format(d));
  return fmtDate.format(d);
}
function nb(s) { return s.replace(/ /g, '\u00a0'); } // keep "Today 02:51" on one line
function enc(segs) { return segs.map(encodeURIComponent).join('/'); }
function ext(n) { var i = n.lastIndexOf('.'); return i > 0 ? n.slice(i + 1).toLowerCase() : ''; }
var KINDS = {
  image: 'png jpg jpeg gif webp avif bmp ico heic heif tif tiff svg raw cr2 nef arw dng psd',
  video: 'mp4 m4v webm mov mkv avi wmv flv mpg mpeg',
  audio: 'mp3 m4a aac wav ogg oga opus flac aiff aif wma',
  archive: 'zip 7z rar tar gz tgz bz2 xz zst dmg iso',
  pdf: 'pdf',
  app: 'exe msi app pkg deb rpm apk appimage',
  code: 'rs py js mjs ts tsx jsx c h cc cpp hpp go java kt swift sh bash zsh ps1 bat cmd sql html htm css scss rb php lua json jsonl xml yaml yml toml ini cfg conf',
  text: 'txt md markdown log csv tsv rtf doc docx odt pages tex srt vtt diff patch'
};
var KIND = {};
Object.keys(KINDS).forEach(function (k) { KINDS[k].split(' ').forEach(function (e) { KIND[e] = k; }); });
var VIEW = {}; // what /v/ serves (mirrors the server's list)
'png jpg jpeg gif webp avif bmp ico'.split(' ').forEach(function (e) { VIEW[e] = 'image'; });
'mp4 m4v webm mov'.split(' ').forEach(function (e) { VIEW[e] = 'video'; });
'mp3 m4a aac wav ogg oga opus flac'.split(' ').forEach(function (e) { VIEW[e] = 'audio'; });
VIEW.pdf = 'pdf';
('txt md markdown log csv tsv json jsonl xml yaml yml toml ini cfg conf rs py js mjs ts tsx jsx c h cc cpp hpp go java kt swift ' +
 'sh bash zsh ps1 bat cmd sql html htm css scss rb php lua r tex srt vtt diff patch').split(' ').forEach(function (e) { VIEW[e] = 'text'; });
var THUMB_MAX = 24 << 20;

function toast(msg, err) {
  var t = el('div', { cls: 'toast' + (err ? ' err' : ''), text: msg });
  $('toasts').appendChild(t);
  var gone = function () { t.classList.add('out'); setTimeout(function () { t.remove(); }, 200); };
  t.addEventListener('click', gone);
  setTimeout(gone, err ? 6000 : 3200);
}
// fl / fr: a one-line box has more text to the left / right (shown as a fade)
function fade(c) {
  var max = c.scrollWidth - c.clientWidth;
  c.classList.toggle('fl', max > 1 && c.scrollLeft > 1);
  c.classList.toggle('fr', max > 1 && c.scrollLeft < max - 1);
}
function copy(text, what) {
  function done() { toast(what || L('Copied')); }
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(done, fallback);
  } else fallback();
  function fallback() {
    var ta = el('textarea', { readonly: true, style: 'position:fixed;top:-100px;opacity:0' });
    ta.value = text; document.body.appendChild(ta); ta.select();
    var ok = false; try { ok = document.execCommand('copy'); } catch (e) {}
    ta.remove();
    if (ok) done(); else window.prompt(L('Copy this:'), text);
  }
}

/* ---------- paths ---------- */
function pageUrl(path) {
  return '/b' + (path.length ? '/' + enc(path) : '');
}
function itemUrl(kind, name) { return '/' + kind + '/' + enc(ls.path.concat([name])); }

/* ---------- header: link status ---------- */
function showLink(l) {
  var c = $('link');
  if (!l || l.kind === 'unknown') { c.hidden = true; return; }
  var cls = 'chip', txt, extra = '';
  if (l.kind === 'usb4') { cls += ' ok'; txt = L('Connected over the USB4 cable'); }
  else if (l.kind === 'cable') { cls += ' ok'; txt = L('Connected over a direct cable'); }
  else if (l.kind === 'loopback') { txt = L('This computer (loopback)'); }
  else if (l.kind === 'wifi') { cls += ' warn'; txt = L('Over Wi-Fi, not the cable: transfers will be slow'); }
  else { cls += ' warn'; txt = L('Not over the USB4 cable'); }
  // The interface name (bridge0, Ethernet 3, ...) means little to the
  // other computer: it goes in the tooltip.
  if (l.iface && l.kind !== 'loopback') extra = L('Interface {0} on {1}', l.iface + (l.desc && l.desc !== l.iface ? ' (' + l.desc + ')' : '') + (l.ip ? ', ' + l.ip : ''), B.host);
  c.className = cls; c.hidden = false; c.textContent = '';
  if (extra) c.title = extra; else c.removeAttribute('title');
  c.appendChild(el('span', { cls: 'dot' }));
  c.appendChild(el('span', { text: txt }));
  if (l.gbps) {
    c.appendChild(el('span', { text: '·' }));
    c.appendChild(el('b', { text: L('last {0} Gb/s', l.gbps.toFixed(l.gbps >= 10 ? 1 : 2)), title: L('Speed of the last large transfer with this browser') }));
  }
}

/* ---------- breadcrumbs ---------- */
function crumbs() {
  var nav = $('crumbs'); nav.textContent = '';
  var parts = [{ name: L('All shares'), path: [], home: true }];
  for (var i = 0; i < ls.path.length; i++) parts.push({ name: ls.path[i], path: ls.path.slice(0, i + 1), home: false });
  parts.forEach(function (p, i) {
    if (i) nav.appendChild(icon('right', 'sep'));
    var last = i === parts.length - 1;
    var kids = p.home ? [icon('home'), p.name] : [p.name];
    var a = last ? el('span', { 'aria-current': 'page', cls: p.home ? 'home' : '' }, kids)
      : el('a', { href: pageUrl(p.path), cls: p.home ? 'home' : '', 'data-path': JSON.stringify(p.path) }, kids);
    nav.appendChild(a);
  });
  var t = ls.path.length ? ls.path[ls.path.length - 1] : L('shared files');
  document.title = L('{0} · cablecopy on {1}', t, B.host);
}

/* ---------- file list ---------- */
function sorted() {
  var f = filter.toLowerCase();
  var v = ls.items.filter(function (it) { return !f || it.n.toLowerCase().indexOf(f) >= 0; });
  var dir = sort.desc ? -1 : 1;
  var byName = function (a, b) { return a.n.localeCompare(b.n, undefined, { numeric: true, sensitivity: 'base' }); };
  v.sort(function (a, b) {
    if (a.d !== b.d) return a.d ? -1 : 1;
    var r = sort.key === 'size' ? a.s - b.s : sort.key === 'date' ? a.m - b.m : 0;
    return (r || byName(a, b)) * dir;
  });
  return v;
}
var view = [];
function kindOf(it) { return it.d ? 'dir' : KIND[ext(it.n)] || 'file'; }
var ICON = { dir: 'folder', image: 'image', video: 'video', audio: 'audio', archive: 'archive', pdf: 'pdf', app: 'app', code: 'code', text: 'text', file: 'file' };

function row(it) {
  var k = kindOf(it), v = !it.d && VIEW[ext(it.n)];
  var tr = el('tr', { 'data-name': it.n, cls: sel.has(it.n) ? 'sel' : '' });
  if (seen && !seen.has(it.n)) tr.classList.add('new');
  var cb = el('input', { type: 'checkbox', 'aria-label': L('Select {0}', it.n) });
  cb.checked = sel.has(it.n);
  cb.addEventListener('change', function () { toggle(it.n, cb.checked); });
  tr.appendChild(el('td', { cls: 'c-sel' }, [cb]));

  var lead;
  if (v === 'image' && it.s <= THUMB_MAX && it.s > 0) {
    var img = el('img', { cls: 'thumb', src: itemUrl('v', it.n), loading: 'lazy', decoding: 'async', alt: '' });
    img.addEventListener('error', function () { img.replaceWith(el('span', { cls: 'ic image' }, [icon('image')])); });
    lead = el('button', { type: 'button', cls: 'thumb', 'aria-label': L('Preview {0}', it.n), tabindex: '-1', onclick: function () { preview(it.n); } }, [img]);
    lead.style.padding = '0'; lead.style.overflow = 'hidden';
    img.style.width = '100%'; img.style.height = '100%'; img.style.objectFit = 'cover';
  } else if (v && v !== 'pdf') {
    lead = el('button', { type: 'button', cls: 'ic ' + k, 'aria-label': L('Preview {0}', it.n), tabindex: '-1', onclick: function () { preview(it.n); } }, [icon(ICON[k])]);
  } else {
    lead = el('span', { cls: 'ic ' + k }, [icon(ICON[k])]);
  }
  var size = (it.p ? '≥ ' : '') + hb(it.s);
  var a = it.d
    ? el('a', { cls: 'n', href: pageUrl(ls.path.concat([it.n])), 'data-dir': it.n, text: it.n })
    : el('a', { cls: 'n', href: itemUrl('f', it.n), download: it.n, text: it.n });
  var sub = it.d ? el('span', { cls: 'sub', text: files(it.f) }) : null;
  var meta = el('span', { cls: 'meta', text: [size].concat(it.d ? [files(it.f)] : [], [when(it.m)]).map(nb).join(' · ') });
  tr.appendChild(el('td', { cls: 'c-name' }, [el('div', { cls: 'nm' }, [lead, el('div', { cls: 'tx' }, [a, sub, meta])])]));
  tr.appendChild(el('td', { cls: 'c-size', text: size, title: L('{0} bytes', it.s.toLocaleString()) }));
  tr.appendChild(el('td', { cls: 'c-date', text: when(it.m), title: fmtFull.format(new Date(it.m * 1000)) }));

  var acts = el('div', { cls: 'acts' });
  if (v === 'pdf') acts.appendChild(el('a', { cls: 'btn icon', href: itemUrl('v', it.n), target: '_blank', rel: 'noopener', title: L('Open in a new tab'), 'aria-label': L('Open {0} in a new tab', it.n) }, [icon('ext')]));
  else if (v) acts.appendChild(el('button', { type: 'button', cls: 'btn icon', title: L('Preview'), 'aria-label': L('Preview {0}', it.n), onclick: function () { preview(it.n); } }, [icon('eye')]));
  if (!it.d) acts.appendChild(el('button', { type: 'button', cls: 'btn icon opt', title: L('Copy download link'), 'aria-label': L('Copy download link for {0}', it.n), onclick: function () {
    copy(location.origin + itemUrl('f', it.n) + KEYQ, L('Link copied') + KEYNOTE);
  } }, [icon('link')]));
  acts.appendChild(it.d
    ? el('button', { type: 'button', cls: 'btn icon', title: L('Download'), 'aria-label': L('Download {0}', it.n), 'aria-haspopup': 'dialog', onclick: function () { dlOpen([it.n]); } }, [icon('download')])
    : el('a', { cls: 'btn icon', href: itemUrl('f', it.n), download: it.n, title: L('Download'), 'aria-label': L('Download {0}', it.n) }, [icon('download')]));
  tr.appendChild(el('td', { cls: 'c-act' }, [acts]));
  return tr;
}

function render() {
  var tb = $('rows'), focusName = null, ae = document.activeElement;
  if (ae && tb.contains(ae)) { var r = ae.closest('tr'); focusName = r && r.getAttribute('data-name'); }
  var focusCls = ae && ae.classList && ae.classList.contains('n') ? 'n' : null;
  view = sorted();
  var frag = document.createDocumentFragment();
  view.forEach(function (it) { frag.appendChild(row(it)); });
  if (!view.length) {
    frag.appendChild(el('tr', { cls: 'empty' }, [el('td', { colspan: '5', text: filter ? L('Nothing here matches “{0}”.', filter) : (ls.path.length ? L('This folder is empty.') : L('Nothing is shared yet.')) })]));
  }
  tb.textContent = ''; tb.appendChild(frag);
  if (focusName) {
    var tr = tb.querySelector('tr[data-name="' + CSS.escape(focusName) + '"]');
    var f = tr && (focusCls ? tr.querySelector('.n') : tr.querySelector('input'));
    if (f) f.focus({ preventScroll: true });
  }
  seen = new Set(ls.items.map(function (i) { return i.n; }));
  document.querySelectorAll('th[data-sort]').forEach(function (th) {
    if (th.getAttribute('data-sort') === sort.key) th.setAttribute('aria-sort', sort.desc ? 'descending' : 'ascending');
    else th.removeAttribute('aria-sort');
  });
  $('sortsel').value = sort.key + (sort.desc ? '-d' : '');
  var tot = 0, nf = 0, part = false;
  ls.items.forEach(function (i) { tot += i.s; nf += i.f; part = part || i.p; });
  var nd = ls.items.filter(function (i) { return i.d; }).length;
  var s = [];
  if (nd) s.push(nd === 1 ? L('{0} folder', nd) : L('{0} folders', nd));
  s.push(L('{0} here', files(ls.items.length - nd)));
  if (nd) s.push(L('{0} files in all', nf));
  s.push((part ? '≥ ' : '') + hb(tot));
  if (filter) s.unshift(L('{0} shown', view.length));
  $('summary').textContent = s.join(' · ');
  $('dl').hidden = !ls.items.length;
  dlMain.set(target(null));
  selUpdate();
  showLink(ls.link);
  upDest();
}

/* ---------- selection ---------- */
function toggle(name, on) {
  if (on) sel.add(name); else sel.delete(name);
  var tr = $('rows').querySelector('tr[data-name="' + CSS.escape(name) + '"]');
  if (tr) { tr.classList.toggle('sel', on); tr.querySelector('input').checked = on; }
  selUpdate();
}
function selUpdate() {
  var names = new Set(ls.items.map(function (i) { return i.n; }));
  sel.forEach(function (n) { if (!names.has(n)) sel.delete(n); });
  var n = sel.size, bytes = 0, part = false;
  ls.items.forEach(function (i) { if (sel.has(i.n)) { bytes += i.s; part = part || i.p; } });
  $('selbar').hidden = !n;
  document.body.classList.toggle('has-sel', !!n);
  if (n) document.body.style.setProperty('--selh', $('selbar').offsetHeight + 'px');
  $('selinfo').textContent = L('{0} selected', n) + ' · ' + (part ? '≥ ' : '') + hb(bytes);
  var sa = $('selall'), vis = view.length && view.every(function (i) { return sel.has(i.n); });
  sa.checked = !!vis; sa.indeterminate = !vis && view.some(function (i) { return sel.has(i.n); });
}
$('selall').addEventListener('change', function () {
  var on = this.checked;
  view.forEach(function (i) { if (on) sel.add(i.n); else sel.delete(i.n); });
  render();
});
$('selclear').addEventListener('click', function () { sel.clear(); render(); });
$('seldl').addEventListener('click', function () { dlOpen(Array.from(sel)); });

/* ---------- downloading folders and selections: loose files or a .zip ---------- */
var PHONE = /iPhone|iPad|Android/i.test(navigator.userAgent);
var OS = /Win/i.test(navigator.userAgent) ? 'windows' : /Mac/i.test(navigator.userAgent) ? 'mac' : 'linux';
// The commands run with the folder to save to in $d, from one of the PICK
// lines: a page on plain http cannot open a folder window, a command can.
// Nothing chosen: nothing is downloaded. tests/web.rs runs all of these.
var PICK = {
  windows: "$d='';Add-Type -AssemblyName System.Windows.Forms;$b=New-Object System.Windows.Forms.FolderBrowserDialog;$b.Description='{TITLE}';if($b.ShowDialog((New-Object System.Windows.Forms.Form -Property @{TopMost=$true})) -eq 'OK'){$d=$b.SelectedPath};",
  mac: "d=$(osascript -e activate -e 'POSIX path of (choose folder with prompt \"{TITLE}\")') && ",
  linux: "d=$(if command -v zenity >/dev/null; then zenity --file-selection --directory --title='{TITLE}'; elif command -v kdialog >/dev/null; then kdialog --title '{TITLE}' --getexistingdirectory .; else pwd; fi) && "
};
var PSHERE = "$d=$PWD.ProviderPath;";
// Windows PowerShell: file by file, because Windows' own tar skips names that
// are not in the system's code page. What is there already (same size and
// time) is left alone, so running it again continues.
var PS = "if($d){$u='{ORIGIN}';$w=New-Object Net.WebClient;$w.Proxy=$null;$w.Encoding=[Text.Encoding]::UTF8;$e=[DateTime]'1970-01-01';foreach($f in ($w.DownloadString($u+'{LIST}')|ConvertFrom-Json).files){$p=[IO.Path]::Combine($d,$f.n);if($f.d){[void][IO.Directory]::CreateDirectory($p);continue};$i=[IO.FileInfo]$p;if($i.Exists -and $i.Length -eq $f.s -and [Math]::Abs(($i.LastWriteTimeUtc-$e).TotalSeconds-$f.m) -lt 3){continue};$f.n;$w.DownloadFile($u+$f.u+'{KEY}',$p);$i.LastWriteTimeUtc=$e.AddSeconds($f.m)}}";
// Two choices, remembered: loose files or one .zip, and whether the command
// asks for the folder (else it saves where the terminal is).
var kind = PHONE ? 'zip' : 'loose', ask = true;
try { kind = localStorage.getItem('cablecopy.kind') || kind; ask = localStorage.getItem('cablecopy.ask') !== '0'; } catch (e) {}
function keep(k, v) { try { localStorage.setItem(k, v); } catch (e) {} }

// What to download: `names` in the folder shown, or all of it (null).
function target(names) {
  var its = ls.items.filter(function (i) { return !names || names.indexOf(i.n) >= 0; });
  var t = { path: ls.path, q: '', names: names, dirs: false, size: 0, files: 0, part: false };
  its.forEach(function (i) { t.size += i.s; t.files += i.d ? i.f : 1; t.dirs = t.dirs || i.d; t.part = t.part || i.p; });
  if (names && names.length === 1) t.path = ls.path.concat(names);
  else if (names) t.q = '?' + names.map(function (n) { return 'n=' + encSh(n); }).join('&');
  t.size = (t.part ? '≥ ' : '') + hb(t.size);
  t.title = (!names ? L('Download everything here') : names.length === 1 ? L('Download {0}', names[0]) : L('Download {0} selected items', names.length)) + ' · ' + t.size;
  t.long = t.q.length > 6000; // more than fits in an address
  return t;
}
// Encoded, so there is nothing in it that a shell would treat specially.
function encSh(s) { return encodeURIComponent(s).replace(/[!'()*]/g, function (c) { return '%' + c.charCodeAt(0).toString(16).toUpperCase(); }); }
function url(t, sub, all) { return (t.path.length ? '/' + sub + '/' + t.path.map(encSh).join('/') : all) + t.q; }
function withKey(u) { return u + (KEYQ && u.indexOf('?') >= 0 ? '&' + KEYQ.slice(1) : KEYQ); }
function command(t) {
  var pick = ask ? PICK[OS].split('{TITLE}').join(L('Choose where to save')) : '';
  return OS === 'windows' ? (pick || PSHERE) + PS.replace('{ORIGIN}', location.origin).replace('{LIST}', withKey(url(t, 'api/files', '/api/files'))).replace('{KEY}', KEYQ)
    : pick + "curl -f '" + location.origin + withKey(url(t, 't', '/all.tar')) + "' | tar -xf -" + (pick ? ' -C "$d"' : '');
}
function how() {
  if (!ask) return OS === 'windows' ? L('Open PowerShell in the folder to save to, and run it.') : L('Open a terminal in the folder to save to, and run it.');
  return OS === 'windows' ? L('Paste it into PowerShell. A window asks where to save.')
    : OS === 'mac' ? L('Paste it into Terminal. A window asks where to save.')
    : L('Paste it into a terminal. A window asks where to save (without zenity or kdialog, it saves into the folder the terminal is in).');
}
function notes() {
  return [ask ? L('It replaces files of the same name in the folder you choose.') : L('It replaces files of the same name there.'),
    OS === 'windows' ? L('If it is interrupted, run it again: it skips the files it has finished.') : L('If it is interrupted, run it again: it starts from the beginning.'),
    B.key ? L('The command includes the access key.') : ''].filter(Boolean).join(L.sp);
}
// The browser's own way to choose the folder, for what is a plain link.
var SAVEAS = /Safari/.test(navigator.userAgent) && !/Chrom|Edg|Android/.test(navigator.userAgent)
  ? L('To choose where it is saved, right-click the button and pick “Download Linked File As”.')
  : L('To choose where it is saved, right-click the button and pick “Save link as”.');

// The choice, once on the page and once in the dialog.
var choosers = [];
function chooser(box, title) {
  var t = null, me = {}, group = 'kind' + choosers.length;
  function card(k, ic, name, text) {
    var i = el('input', { type: 'radio', name: group, value: k, onchange: function () { kind = k; keep('cablecopy.kind', k); all(); } });
    me[k] = i;
    return el('label', { cls: 'kind' }, [i, el('span', { cls: 'ic' }, [icon(ic)]), el('span', null, [el('b', { text: name }), el('span', { cls: 'small muted', text: text })])]);
  }
  var hint = el('p', { cls: 'small' }), cmd = el('code', { cls: 'one', tabindex: '0' }), note = el('p', { cls: 'small muted' });
  var askBox = el('input', { type: 'checkbox', onchange: function () { ask = askBox.checked; keep('cablecopy.ask', ask ? '1' : '0'); all(); } });
  var way1 = el('div', { cls: 'way' }, [
    el('p', null, [el('b', { text: L('With a command') }), ' ', hint]),
    el('div', { cls: 'cmd' }, [cmd, el('button', { cls: 'btn primary', type: 'button', onclick: function () { copy(cmd.textContent, L('Command copied') + KEYNOTE); } }, [icon('copy'), el('span', { text: L('Copy') })])]),
    el('p', { cls: 'small' }, [el('label', { cls: 'ask' }, [askBox, L('Ask where to save')])]), note]);
  var goText = el('span'), goNote = el('span', { cls: 'small muted' });
  var go = el('button', { cls: 'btn', type: 'button', onclick: function () {
    var list = t; go.disabled = true;
    looseFiles(list).then(oneByOne).catch(function (e) { toast(e.message, true); }).then(function () { go.disabled = false; });
  } }, [icon('download'), goText]);
  var way2 = el('div', { cls: 'way' }, [el('p', null, [el('b', { text: L('In the browser, one by one') }), ' ', goNote]), el('p', null, [go])]);
  var loose = el('div', { cls: 'pane' }, [way1, way2]);
  var zipText = el('span');
  var zip = el('a', { cls: 'btn primary big', onclick: function (e) {
    if (t.long) { e.preventDefault(); zipForm(t); }
    toast(L('Zipping {0} — the browser shows the progress', t.size));
  } }, [icon('download'), zipText]);
  var zipped = el('div', { cls: 'pane' }, [el('div', { cls: 'way' }, [el('p', null, [zip]), el('p', { cls: 'small muted mouse', text: SAVEAS })])]);
  cmd.addEventListener('scroll', function () { fade(cmd); }, { passive: true });
  window.addEventListener('resize', function () { fade(cmd); });
  box.appendChild(el('fieldset', { cls: 'kinds' }, [
    el('legend', { cls: 'sr-only', text: L('Loose files or one .zip') }),
    card('loose', 'folder', L('Loose files'), L('Files and folders as they are, nothing to unpack. Best for big folders.')),
    card('zip', 'archive', L('One .zip'), L('One click, one file. Unpacking it needs as much space again.'))]));
  box.appendChild(loose); box.appendChild(zipped);
  function draw() {
    if (!t) return;
    title.textContent = t.title;
    me[kind === 'zip' ? 'zip' : 'loose'].checked = true;
    loose.hidden = kind === 'zip'; zipped.hidden = !loose.hidden;
    way1.hidden = PHONE || t.long;
    way1.classList.toggle('first', t.dirs); way2.classList.toggle('first', !t.dirs);
    go.classList.toggle('primary', !t.dirs || way1.hidden);
    hint.textContent = (t.dirs ? L('Keeps the subfolders.') + L.sp : '') + how();
    var c = command(t);
    if (cmd.textContent !== c) { cmd.textContent = c; cmd.scrollLeft = 0; }
    askBox.checked = ask; note.textContent = notes();
    goText.textContent = L('Download {0}', files(t.files));
    goNote.textContent = t.dirs ? L('All files go to your downloads folder, without the subfolders.') : L('They go to your downloads folder, unless your browser asks for each file.');
    zipText.textContent = L('Download .zip ({0})', t.size);
    zip.setAttribute('href', t.long ? '#' : url(t, 'z', '/all.zip'));
    requestAnimationFrame(function () { fade(cmd); });
  }
  function all() { choosers.forEach(function (c) { c.draw(); }); }
  var it = { set: function (n) { t = n; draw(); }, draw: draw };
  choosers.push(it);
  return it;
}
var dlMain = chooser($('dlbox'), $('dlt')), dlDialog = chooser($('dldbox'), $('dldt'));
function dlOpen(names) {
  if (!names.length) return;
  // One file is just that file.
  var f = names.length === 1 && ls.items.find(function (i) { return i.n === names[0] && !i.d; });
  if (f) { oneByOne([{ n: f.n, u: itemUrl('f', f.n) }]); return; }
  $('dld').showModal();
  dlDialog.set(target(names));
}
$('dldx').addEventListener('click', function () { $('dld').close(); });

function looseFiles(t) {
  if (t.long) { // file by file from the list, folder by folder
    return Promise.all(t.names.map(function (n) {
      var i = ls.items.find(function (i) { return i.n === n; });
      return i && !i.d ? [{ n: n, u: itemUrl('f', n) }] : looseFiles({ path: t.path.concat([n]), q: '' });
    })).then(function (l) { return [].concat.apply([], l); });
  }
  return fetch(url(t, 'api/files', '/api/files'), { credentials: 'same-origin', cache: 'no-store' }).then(function (r) {
    if (!r.ok) throw new Error(r.status === 404 ? GONE : 'HTTP ' + r.status);
    return r.json();
  }).then(function (j) { return j.files.filter(function (f) { return !f.d; }); });
}
// One click per file. Browsers drop downloads that are started too quickly.
function oneByOne(list) {
  if (!list.length) return;
  if (list.length > 100 && !confirm(L('Start {0} separate downloads? The command or the .zip is easier for this many files.', list.length))) return;
  toast(list.length === 1 ? L('Starting {0} download. Keep this page open until they have all started.', 1) : L('Starting {0} downloads. Keep this page open until they have all started.', list.length));
  var i = 0;
  (function next() {
    var f = list[i++];
    var a = el('a', { href: f.u, download: f.n.split('/').pop(), hidden: true });
    document.body.appendChild(a); a.click(); a.remove();
    if (i < list.length) setTimeout(next, 400);
  })();
}
// A selection too long for an address: a form posted into a hidden frame. The
// .zip downloads and the page stays; an error loads in the frame and is shown.
var zipFrame = null;
function zipForm(t) {
  if (!zipFrame) {
    zipFrame = el('iframe', { name: 'zipframe', title: L('Download'), hidden: true, 'aria-hidden': 'true' });
    zipFrame.addEventListener('load', function () {
      var s = '';
      try { var d = zipFrame.contentDocument; s = d && d.body ? d.body.textContent.trim() : ''; } catch (e) { s = L('The download failed.'); }
      if (s) toast(L('Could not make the .zip: {0}', LM(s)), true);
    });
    document.body.appendChild(zipFrame);
  }
  var f = el('form', { method: 'post', action: '/zip', target: 'zipframe', hidden: true });
  t.path.forEach(function (p) { var i = el('input', { type: 'hidden', name: 'b' }); i.value = p; f.appendChild(i); });
  t.names.forEach(function (n) { var i = el('input', { type: 'hidden', name: 'n' }); i.value = n; f.appendChild(i); });
  document.body.appendChild(f); f.submit(); f.remove();
}

/* ---------- sorting, filtering, keyboard ---------- */
document.querySelectorAll('th[data-sort] button').forEach(function (b) {
  b.addEventListener('click', function () {
    var k = b.parentNode.getAttribute('data-sort');
    if (sort.key === k) sort.desc = !sort.desc; else { sort.key = k; sort.desc = k !== 'name'; }
    try { localStorage.setItem('cablecopy.sort', JSON.stringify(sort)); } catch (e) {}
    render();
  });
});
var ssel = $('sortsel');
ssel.addEventListener('change', function () {
  var v = ssel.value.split('-');
  sort = { key: v[0], desc: v[1] === 'd' };
  try { localStorage.setItem('cablecopy.sort', JSON.stringify(sort)); } catch (e) {}
  render();
});
var q = $('q');
q.addEventListener('input', function () { filter = q.value.trim(); render(); });
q.addEventListener('keydown', function (e) {
  if (e.key === 'Escape') { q.value = ''; filter = ''; render(); }
  if (e.key === 'ArrowDown' || e.key === 'Enter') { var a = $('rows').querySelector('.n'); if (a) { e.preventDefault(); a.focus(); } }
});
document.addEventListener('keydown', function (e) {
  var t = e.target, typing = t.tagName === 'INPUT' && t.type !== 'checkbox' || t.tagName === 'TEXTAREA';
  if (e.key === '/' && !typing && !document.querySelector('dialog[open]')) { e.preventDefault(); q.focus(); q.select(); }
});
$('rows').addEventListener('keydown', function (e) {
  var tr = e.target.closest && e.target.closest('tr');
  if (!tr || !tr.getAttribute('data-name')) return;
  var go = function (o) { if (o) { var a = o.querySelector('.n'); if (a) { e.preventDefault(); a.focus(); } } };
  if (e.key === 'ArrowDown' || e.key === 'j') go(tr.nextElementSibling);
  else if (e.key === 'ArrowUp' || e.key === 'k') { if (tr.previousElementSibling) go(tr.previousElementSibling); else { e.preventDefault(); q.focus(); } }
  else if (e.key === ' ' && e.target.type !== 'checkbox') { e.preventDefault(); var n = tr.getAttribute('data-name'); toggle(n, !sel.has(n)); }
  else if (e.key === 'Backspace' && ls.path.length) { e.preventDefault(); nav(ls.path.slice(0, -1), true); }
});

/* ---------- navigation and live updates ---------- */
var loading = 0, GONE = L('That folder is gone.');
function fetchLs(path) {
  var url = '/api/ls' + (path.length ? '/' + enc(path) : '');
  return fetch(url, { credentials: 'same-origin', cache: 'no-store' }).then(function (r) {
    if (r.status === 401) { location.reload(); throw new Error('key'); }
    if (!r.ok) throw new Error(r.status === 404 ? GONE : 'HTTP ' + r.status);
    return r.json();
  });
}
function nav(path, push) {
  var my = ++loading;
  return fetchLs(path).then(function (j) {
    if (my !== loading) return;
    var same = JSON.stringify(j.path) === JSON.stringify(ls.path);
    ls = j;
    if (!same) { sel.clear(); seen = null; filter = ''; q.value = ''; }
    if (push) history.pushState({ path: ls.path }, '', pageUrl(ls.path));
    crumbs(); render();
    if (!same) { window.scrollTo(0, 0); var a = $('rows').querySelector('.n'); if (push && a && document.activeElement !== q) a.focus({ preventScroll: true }); }
  }).catch(function (e) { if (e.message !== 'key') toast(e.message, true); });
}
document.addEventListener('click', function (e) {
  if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
  var a = e.target.closest && e.target.closest('a[data-dir],a[data-path]');
  if (!a) return;
  e.preventDefault();
  var p = a.hasAttribute('data-dir') ? ls.path.concat([a.getAttribute('data-dir')]) : JSON.parse(a.getAttribute('data-path'));
  nav(p, true);
});
window.addEventListener('popstate', function (e) {
  var p = e.state && e.state.path;
  if (p) nav(p, false); else location.reload();
});
history.replaceState({ path: ls.path }, '', location.pathname);
function poll() {
  if (document.hidden || document.querySelector('dialog[open]')) return;
  var my = loading, home = !ls.path.length;
  fetchLs(ls.path).then(function (j) {
    if (my !== loading) return;
    var other = JSON.stringify(j.upload) !== JSON.stringify(ls.upload);
    var changed = JSON.stringify(j.items) !== JSON.stringify(ls.items);
    var linkChanged = JSON.stringify(j.link) !== JSON.stringify(ls.link);
    ls = j;
    if (other) crumbs();
    if (changed || other) render(); else if (linkChanged) showLink(ls.link);
  }).catch(function (e) {
    if (my === loading && !home && e.message === GONE) nav([], false);
  });
}
setInterval(poll, 4000);
document.addEventListener('visibilitychange', function () { if (!document.hidden) poll(); });

/* ---------- preview ---------- */
var pv = $('pv'), pvIdx = -1;
function previewable() { return view.filter(function (i) { return !i.d && VIEW[ext(i.n)] && VIEW[ext(i.n)] !== 'pdf'; }); }
function preview(name) {
  var list = previewable();
  pvIdx = list.findIndex(function (i) { return i.n === name; });
  if (pvIdx < 0) return;
  showPv(list);
  if (!pv.open) pv.showModal();
}
function showPv(list) {
  var it = list[pvIdx], t = VIEW[ext(it.n)], body = $('pvbody'), src = itemUrl('v', it.n);
  $('pvt').textContent = it.n;
  $('pvs').textContent = hb(it.s) + ' · ' + when(it.m);
  $('pvdl').href = itemUrl('f', it.n); $('pvdl').setAttribute('download', it.n);
  ['pvprev', 'pvnext', 'pvpos'].forEach(function (id) { $(id).hidden = list.length < 2; });
  $('pvpos').textContent = (pvIdx + 1) + ' / ' + list.length;
  body.textContent = '';
  if (t === 'image') body.appendChild(el('img', { src: src, alt: it.n }));
  else if (t === 'video') body.appendChild(el('video', { src: src, controls: true, autoplay: true, playsinline: true }));
  else if (t === 'audio') body.appendChild(el('audio', { src: src, controls: true, autoplay: true }));
  else if (t === 'text') {
    var pre = el('pre', { text: L('Loading…') }); body.appendChild(pre);
    var LIM = 512 << 10;
    fetch(src, { headers: it.s > LIM ? { Range: 'bytes=0-' + (LIM - 1) } : {} }).then(function (r) { return r.text(); })
      .then(function (s) { pre.textContent = s + (it.s > LIM ? '\n\n' + L('… (first {0} of {1} shown; download for the rest)', hb(LIM), hb(it.s)) : ''); })
      .catch(function () { pre.textContent = L('Could not load the preview.'); });
  }
}
function step(d) { var l = previewable(); if (l.length < 2) return; pvIdx = (pvIdx + d + l.length) % l.length; showPv(l); }
$('pvprev').addEventListener('click', function () { step(-1); });
$('pvnext').addEventListener('click', function () { step(1); });
$('pvx').addEventListener('click', function () { pv.close(); });
pv.addEventListener('close', function () { $('pvbody').textContent = ''; });
pv.addEventListener('click', function (e) { if (e.target === pv) pv.close(); });
pv.addEventListener('keydown', function (e) {
  if (e.key === 'ArrowLeft') { e.preventDefault(); step(-1); }
  if (e.key === 'ArrowRight') { e.preventDefault(); step(1); }
});

/* ---------- QR / open elsewhere ---------- */
var qrd = $('qrd');
$('qrbtn').addEventListener('click', function () {
  var url = location.origin + '/' + KEYQ;
  $('qrkey').hidden = !B.key;
  $('qrurl').textContent = url;
  $('qrimg').src = '/qr.svg';
  qrd.showModal();
});
$('qrx').addEventListener('click', function () { qrd.close(); });
qrd.addEventListener('click', function (e) { if (e.target === qrd) qrd.close(); });
$('qrcopy').addEventListener('click', function () { copy($('qrurl').textContent, L('Address copied') + KEYNOTE); });

/* ---------- uploads ---------- */
var CHUNK = 64 << 20, MAXC = 3, ups = [], active = 0, uid = 0;
function rid() { var s = ''; while (s.length < 16) s += Math.random().toString(36).slice(2); return s.slice(0, 16); }
function upDir() { // where uploads from this folder go, as shown to people
  if (!ls.upload) return '';
  var d = ls.upload.dir, sep = d.indexOf('\\') >= 0 && d.indexOf('/') < 0 ? '\\' : '/';
  if (!ls.up) return d;
  return d.replace(/[\\/]+$/, '') + sep + ls.up.split('/').join(sep);
}
function upDest() {
  $('up').hidden = !ls.upload; // can change on the other computer
  if (!ls.upload) return;
  var here = ls.up != null;
  $('updest').textContent = (here || !ls.path.length ? L('Saved on {0} in {1}.', B.host, upDir()) : L('Saved on {0} in {1} (not in this folder).', B.host, upDir())) + L.sp + (
    ls.upload.onExist === 'overwrite' ? L('Files with the same name are replaced.') :
    ls.upload.onExist === 'skip' ? L('Identical files are left alone; others get a “ (1)” name.') :
    L('Nothing is replaced: a file or folder that is already there gets a “ (1)” name.'));
  var name = ls.up ? ls.up.split('/').pop() : '';
  $('uph').textContent = L('Send files to {0}', B.host + (name ? ' · ' + name : ''));
  $('dropov').querySelector('b').textContent = name ? L('Drop to send to {0} on {1}', name, B.host) : L('Drop to send to {0}', B.host);
}
{
  var drop = $('drop'), pf = $('pf'), pd = $('pd');
  pf.addEventListener('change', function () { add(fromInput(pf)); });
  pd.addEventListener('change', function () { add(fromInput(pd)); });
  $('pfb').addEventListener('click', function () { pf.click(); });
  $('pdb').addEventListener('click', function () { pd.click(); });
  drop.addEventListener('click', function (e) { if (e.target === drop || e.target.closest('.drop-t,.drop-ic')) pf.click(); });
  var depth = 0, ov = $('dropov');
  var hasFiles = function (e) { return ls.upload && e.dataTransfer && Array.prototype.indexOf.call(e.dataTransfer.types || [], 'Files') >= 0; };
  window.addEventListener('dragenter', function (e) { if (!hasFiles(e)) return; e.preventDefault(); depth++; ov.hidden = false; drop.classList.add('over'); });
  window.addEventListener('dragover', function (e) { if (!hasFiles(e)) return; e.preventDefault(); e.dataTransfer.dropEffect = 'copy'; });
  window.addEventListener('dragleave', function (e) { if (!hasFiles(e)) return; depth = Math.max(0, depth - 1); if (!depth) { ov.hidden = true; drop.classList.remove('over'); } });
  window.addEventListener('drop', function (e) {
    if (!hasFiles(e)) return;
    e.preventDefault(); depth = 0; ov.hidden = true; drop.classList.remove('over');
    var items = e.dataTransfer.items, out = [], ps = [];
    if (items && items.length && items[0].webkitGetAsEntry) {
      for (var i = 0; i < items.length; i++) { var en = items[i].webkitGetAsEntry(); if (en) ps.push(walk(en, '', out)); }
      Promise.all(ps).then(function () { add(out); });
    } else {
      var fl = e.dataTransfer.files;
      for (var j = 0; j < fl.length; j++) out.push({ file: fl[j], rel: fl[j].name });
      add(out);
    }
  });
  $('upclear').addEventListener('click', function () {
    ups = ups.filter(function (u) { if (u.state === 'done' || u.state === 'canceled') { u.li.remove(); return false; } return true; });
    totals();
  });
  window.addEventListener('beforeunload', function (e) { if (active) { e.preventDefault(); e.returnValue = ''; } });
}
function fromInput(inp) {
  var l = [];
  for (var i = 0; i < inp.files.length; i++) { var f = inp.files[i]; l.push({ file: f, rel: f.webkitRelativePath || f.name }); }
  inp.value = '';
  return l;
}
function walk(entry, path, out) {
  return new Promise(function (res) {
    if (entry.isFile) entry.file(function (f) { out.push({ file: f, rel: path + f.name }); res(); }, function () { res(); });
    else if (entry.isDirectory) {
      var rd = entry.createReader(), all = [];
      (function more() {
        rd.readEntries(function (es) {
          if (!es.length) Promise.all(all.map(function (e) { return walk(e, path + entry.name + '/', out); })).then(res);
          else { all = all.concat(Array.prototype.slice.call(es)); more(); }
        }, function () { res(); });
      })();
    } else res();
  });
}
function add(list) {
  if (!list.length) return;
  var batch = rid().slice(0, 10), into = ls.up || '';
  list.forEach(function (x) {
    var u = { n: ++uid, file: x.file, rel: x.rel, into: into, batch: batch, state: 'queued', sent: 0, speed: 0, samples: [], id: x.file.size > CHUNK ? rid() : null };
    u.li = upRow(u);
    $('uplist').appendChild(u.li);
    ups.push(u);
  });
  pump(); totals();
  // Show the progress (it is usually below the fold after picking files).
  var box = $('uptotal'), r = box.getBoundingClientRect();
  if (r.top < 0 || r.bottom > window.innerHeight) box.scrollIntoView({ block: 'center', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
}
function upRow(u) {
  var li = el('li');
  u.stEl = el('span', { cls: 'st' });
  u.dEl = el('span', { cls: 'd' });
  u.barEl = el('div', { cls: 'bar' }, [el('div')]);
  u.aEl = el('span', { cls: 'a' });
  li.appendChild(u.stEl);
  li.appendChild(el('span', { cls: 'n', text: u.rel, title: u.into ? L('To {0}', u.into + '/' + u.rel) : null }));
  li.appendChild(u.aEl);
  li.appendChild(u.barEl);
  li.appendChild(u.dEl);
  paint(u, li);
  return li;
}
function paint(u, li) {
  li = li || u.li;
  li.className = u.state + (u.renamed ? ' renamed' : '');
  var st = { queued: 'upload', uploading: 'retry', done: 'check', error: 'warn', canceled: 'x' }[u.state];
  u.stEl.textContent = ''; u.stEl.appendChild(icon(st, u.state === 'uploading' ? 'spin' : ''));
  var size = u.file.size, d;
  if (u.state === 'queued') d = hb(size) + ' · ' + (u.sent ? L('waiting (will resume at {0})', hb(u.sent)) : L('waiting'));
  else if (u.state === 'uploading') d = L('{0} of {1}', hb(u.sent), hb(size)) + (u.speed ? ' · ' + rate(u.speed) + ' · ' + eta((size - u.sent) / u.speed) : '') + (u.retrying ? ' · ' + u.retrying : '');
  else if (u.state === 'done') d = u.note;
  else if (u.state === 'error') d = u.err;
  else d = L('Canceled');
  u.dEl.textContent = d;
  u.barEl.hidden = !(u.state === 'uploading' || u.state === 'queued' && u.sent);
  u.barEl.firstChild.style.width = (size ? 100 * u.sent / size : 100) + '%';
  u.aEl.textContent = '';
  if (u.state === 'queued' || u.state === 'uploading')
    u.aEl.appendChild(el('button', { type: 'button', cls: 'btn icon', title: L('Cancel'), 'aria-label': L('Cancel {0}', u.rel), onclick: function () { cancel(u); } }, [icon('x')]));
  if (u.state === 'error' || u.state === 'canceled')
    u.aEl.appendChild(el('button', { type: 'button', cls: 'btn icon', title: u.id ? L('Retry (resumes)') : L('Retry'), 'aria-label': L('Retry {0}', u.rel), onclick: function () { retry(u); } }, [icon('retry')]));
}
function cancel(u) {
  if (u.state === 'uploading') { u.canceled = true; if (u.xhr) u.xhr.abort(); }
  else if (u.state === 'queued') { u.state = 'canceled'; paint(u); totals(); }
}
function retry(u) { u.state = 'queued'; u.canceled = false; u.err = ''; paint(u); pump(); totals(); }
function pump() {
  while (active < MAXC) {
    var u = ups.find(function (x) { return x.state === 'queued'; });
    if (!u) break;
    active++; u.state = 'uploading'; u.t0 = performance.now(); u.s0 = 0; u.samples = []; paint(u);
    (u.id ? chunked(u) : single(u)).then(function (u) { return function (j) {
      u.state = 'done'; u.sent = u.file.size;
      u.renamed = !!j.renamed;
      u.note = j.unchanged ? L('Already there, identical: left as it was') :
        j.renamed ? L('Saved as {0} (the name was taken)', j.saved) :
        doneNote(u);
    }; }(u), function (u) { return function (e) {
      if (u.canceled) { u.state = 'canceled'; } else { u.state = 'error'; u.err = e.message || String(e); }
    }; }(u)).then(function (u) { return function () {
      active--; u.xhr = null; u.retrying = ''; paint(u); totals(); pump(); refreshSoon();
    }; }(u));
  }
  totals();
}
// Only what was sent since the timer started counts for the speed (a
// resumed upload starts where the last try stopped).
function doneNote(u) {
  var size = u.file.size, moved = size - (u.s0 || 0), t = (performance.now() - u.t0) / 1000;
  if (!u.s0) return L('Sent {0} in {1}', hb(size), secs(u)) + (size > (8 << 20) ? ' · ' + rate(moved / t) : '');
  return L('Sent the last {0} of {1} in {2} (resumed)', hb(moved), hb(size), secs(u)) + (moved > (8 << 20) ? ' · ' + rate(moved / t) : '');
}
function secs(u) { var s = (performance.now() - u.t0) / 1000; return L('{0} s', s.toFixed(s < 1 ? 2 : 1)); }
function qs(u, extra) {
  return 'path=' + encodeURIComponent(u.rel) + '&batch=' + u.batch + (u.into ? '&into=' + encodeURIComponent(u.into) : '') +
    (u.file.lastModified ? '&mtime=' + u.file.lastModified : '') + (extra || '');
}
function put(u, url, body, headers, base) {
  return new Promise(function (res, rej) {
    var x = new XMLHttpRequest(); u.xhr = x;
    x.open('PUT', url);
    for (var h in headers) x.setRequestHeader(h, headers[h]);
    x.upload.onprogress = function (e) { progress(u, base + e.loaded); };
    x.onload = function () {
      var j = {}; try { j = JSON.parse(x.responseText); } catch (e) {}
      if (x.status === 201 || x.status === 200 || x.status === 409) res({ status: x.status, j: j });
      else { var er = new Error(LM((x.responseText || 'HTTP ' + x.status).trim())); er.fatal = x.status < 500 || x.status === 507; rej(er); }
    };
    x.onerror = function () { rej(new Error(L('Connection lost'))); };
    x.onabort = function () { rej(new Error(L('Canceled'))); };
    x.send(body);
  });
}
function progress(u, sent) {
  var now = performance.now();
  u.sent = sent;
  u.samples.push([now, sent]);
  while (u.samples.length > 2 && now - u.samples[0][0] > 3000) u.samples.shift();
  var a = u.samples[0];
  if (now - a[0] > 250) u.speed = (sent - a[1]) / ((now - a[0]) / 1000);
  if (!u.painted || now - u.painted > 200) { u.painted = now; paint(u); totals(); }
}
function single(u) {
  return put(u, '/upload?' + qs(u), u.file, {}, 0).then(function (r) { return r.j; });
}
function chunked(u) {
  var size = u.file.size, tries = 0;
  function status() {
    return fetch('/api/upload?' + qs(u, '&id=' + u.id), { cache: 'no-store' }).then(function (r) { return r.ok ? r.json() : { have: 0 }; }).then(function (j) { return j.have || 0; });
  }
  function from(a) {
    if (u.canceled) return Promise.reject(new Error(L('Canceled')));
    var b = Math.min(size, a + CHUNK) - 1;
    return put(u, '/upload?' + qs(u, '&id=' + u.id), u.file.slice(a, b + 1), { 'Content-Range': 'bytes ' + a + '-' + b + '/' + size }, a)
      .then(function (r) {
        tries = 0; u.retrying = '';
        if (r.status === 201) return r.j;
        return from(r.j.have != null ? r.j.have : b + 1);
      }, function (e) {
        if (u.canceled || e.fatal || ++tries > 6) throw e;
        var wait = Math.min(30, Math.pow(2, tries)) * 1000;
        u.retrying = L('connection lost, retrying in {0} s', wait / 1000); paint(u);
        return new Promise(function (r) { setTimeout(r, wait); }).then(status).then(function (have) { u.retrying = L('resuming'); return from(have); });
      });
  }
  return (u.sent ? status() : Promise.resolve(0)).then(function (have) { u.s0 = have; u.sent = have; return from(have); });
}
function totals() {
  var live = ups.filter(function (u) { return u.state === 'queued' || u.state === 'uploading'; });
  var fin = ups.filter(function (u) { return u.state === 'done' || u.state === 'canceled'; });
  $('upclear').hidden = !fin.length;
  var box = $('uptotal');
  if (!live.length) {
    var cnt = function (st) { return ups.filter(function (u) { return u.state === st; }).length; };
    var ok = cnt('done'), bad = cnt('error'), gone = cnt('canceled'), parts = [];
    box.hidden = !ups.length;
    $('upfill').style.width = ok ? '100%' : '0';
    if (ok) parts.push(L('Done: {0} sent', files(ok)));
    if (gone) parts.push(ok ? L('canceled: {0}', files(gone)) : L('Canceled') + ' · ' + files(gone));
    if (bad) parts.push(ok || gone ? L('{0} failed (retry below)', files(bad)) : L('Failed: {0} (retry below)', files(bad)));
    $('upstat').textContent = parts.join(ok ? L(', ') : ' · ');
    return;
  }
  var total = 0, sent = 0, sp = 0;
  ups.forEach(function (u) { if (u.state !== 'canceled' && u.state !== 'error') { total += u.file.size; sent += u.sent; } });
  live.forEach(function (u) { if (u.state === 'uploading') sp += u.speed || 0; });
  box.hidden = false;
  $('upfill').style.width = (total ? 100 * sent / total : 0) + '%';
  var queued = live.filter(function (u) { return u.state === 'queued'; }).length;
  $('upstat').textContent = L('{0} of {1}', hb(sent), hb(total)) + (sp ? ' · ' + rate(sp) + ' · ' + eta((total - sent) / sp) : '') +
    ' · ' + (queued ? L('{0} sending, {1} waiting', live.length - queued, queued) : L('{0} sending', live.length));
}
var rsTimer = 0;
function refreshSoon() { clearTimeout(rsTimer); rsTimer = setTimeout(poll, 600); }

/* ---------- get the app ---------- */
if (B.apps && B.apps.length) {
  $('get').hidden = false;
  var ua = navigator.userAgent, plat = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || '';
  var mobile = /iPhone|iPad|Android/i.test(ua);
  var os = mobile ? null : /Win/i.test(plat + ' ' + ua) ? 'windows' : /Mac/i.test(plat) ? 'darwin' : /Linux/i.test(plat) ? 'linux' : null;
  var arm = /arm|aarch64/i.test(plat + ' ' + ua);
  var rec = null;
  if (os) {
    var same = B.apps.filter(function (a) { return a.name.indexOf(os) >= 0; });
    rec = same.find(function (a) { return /arm64/.test(a.name) === (os === 'darwin' ? true : arm); }) || same[0] || null;
  }
  var box = $('apps');
  var pick = function (a) {
    $('runbox').hidden = false;
    $('runlbl').textContent = a.name.indexOf('windows') >= 0 ? L('Then, in PowerShell, start it (it opens in the browser):') : L('Then, in a terminal, start it (it opens in the browser):');
    $('runcmd').textContent = a.run; $('runcmd').scrollLeft = 0; fade($('runcmd'));
    $('runnote').textContent = a.name.indexOf('windows') >= 0 ? L('Or double-click it in Downloads. Windows may ask to allow it on private networks: allow it.') :
      a.name.indexOf('darwin') >= 0 ? L('xattr -c clears the download quarantine so macOS lets it run.') : '';
    box.querySelectorAll('.app').forEach(function (x) { x.classList.toggle('rec', x.getAttribute('data-n') === a.name); });
  };
  B.apps.forEach(function (a) {
    var ic = /windows/.test(a.name) ? 'app' : /darwin/.test(a.name) ? 'app' : 'code';
    var card = el('a', { cls: 'app', href: '/get/' + encodeURIComponent(a.name), download: a.name, 'data-n': a.name, onclick: function () { pick(a); } }, [
      el('span', { cls: 'ic' }, [icon(ic)]),
      el('span', { cls: 'tx' }, [
        el('b', { text: LM(a.label) }),
        el('span', { cls: 'l2', title: a.name + ' · ' + hb(a.size) }, [el('span', { cls: 'fn', text: a.name }), el('span', { cls: 'sz', text: '· ' + hb(a.size) })])])
    ]);
    if (a === rec) card.appendChild(el('span', { cls: 'badge', text: L('This computer') }));
    box.appendChild(card);
  });
  if (rec) { pick(rec); box.insertBefore(box.querySelector('[data-n="' + CSS.escape(rec.name) + '"]'), box.firstChild); }
  else if (os) {
    var osName = os === 'windows' ? 'Windows' : os === 'darwin' ? 'macOS' : 'Linux';
    $('getnote').hidden = false;
    $('getnote').textContent = L('None of these runs on this computer ({0}): the other computer only has its own build. Get the {0} build from github.com/peepeetee/cablecopy/releases.', osName);
  }
  $('runcmd').addEventListener('scroll', function () { fade(this); }, { passive: true });
  window.addEventListener('resize', function () { fade($('runcmd')); });
  $('runcopy').addEventListener('click', function () { copy($('runcmd').textContent, L('Command copied')); });
}

crumbs();
render();
})();
